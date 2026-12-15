"""Hardened Paramiko SSH and SFTP client utilities for Sync_SL."""

import os
from pathlib import Path
import posixpath
import stat
from types import TracebackType

import paramiko

from sync_sl.deployer import CERT_FILE_MODE, KEY_FILE_MODE
from sync_sl.models import DEFAULT_CONNECT_TIMEOUT, DEFAULT_SFTP_TIMEOUT

MAX_REMOTE_FILE_BYTES = 1_048_576  # 1 MiB
DOWNLOAD_CHUNK_BYTES = 65_536  # 64 KiB


class SSHTransferError(Exception):
    """Raised when an SSH connection or SFTP file transfer fails."""


class RemoteFileError(SSHTransferError):
    """Raised when a remote certificate or key file fails pre-checks or size limits."""


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


class RemoteSession:
    """Context-managed SSH + SFTP session with strict key auth and timeouts."""

    def __init__(
        self,
        *,
        hostname: str,
        port: int,
        username: str,
        key_filename: str,
        known_hosts: str,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        sftp_timeout: float = DEFAULT_SFTP_TIMEOUT,
    ) -> None:
        self._hostname = hostname
        self._port = port
        self._username = username
        self._key_filename = key_filename
        self._known_hosts = known_hosts
        self._connect_timeout = connect_timeout
        self._sftp_timeout = sftp_timeout
        self._client: paramiko.SSHClient | None = None
        self._sftp: paramiko.SFTPClient | None = None

    def __enter__(self) -> "RemoteSession":
        client = paramiko.SSHClient()
        try:
            client.load_host_keys(self._known_hosts)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(
                hostname=self._hostname,
                port=self._port,
                username=self._username,
                key_filename=self._key_filename,
                timeout=self._connect_timeout,
                banner_timeout=self._connect_timeout,
                auth_timeout=self._connect_timeout,
                allow_agent=False,
                look_for_keys=False,
            )
            sftp = client.open_sftp()
            channel = sftp.get_channel()
            if channel is not None:
                channel.settimeout(self._sftp_timeout)
        except FileNotFoundError as exc:
            client.close()
            raise SSHTransferError(f"Required SSH file not found: {exc}") from exc
        except (paramiko.SSHException, OSError, EOFError) as exc:
            client.close()
            raise SSHTransferError(str(exc)) from exc

        self._client = client
        self._sftp = sftp
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        try:
            if self._sftp is not None:
                try:
                    self._sftp.close()
                except Exception:
                    pass
        finally:
            self._sftp = None
            if self._client is not None:
                try:
                    self._client.close()
                finally:
                    self._client = None

    def _require_sftp(self) -> paramiko.SFTPClient:
        if self._sftp is None:
            raise SSHTransferError("RemoteSession is not connected")
        return self._sftp

    def download_file(
        self,
        remote_path: str,
        local_dest: Path,
        *,
        mode: int = KEY_FILE_MODE,
        max_bytes: int = MAX_REMOTE_FILE_BYTES,
    ) -> int:
        """Validate remote target via sftp.stat() and stream into local_dest with a byte cap."""
        sftp = self._require_sftp()

        try:
            st = sftp.stat(remote_path)
        except (paramiko.SFTPError, OSError) as exc:
            raise RemoteFileError(
                f"Cannot stat remote file '{remote_path}': {exc}"
            ) from exc

        if st.st_mode is None or not stat.S_ISREG(st.st_mode):
            raise RemoteFileError(
                f"Remote path is not a regular file: '{remote_path}'"
            )

        if st.st_size is None or st.st_size <= 0:
            raise RemoteFileError(f"Remote file is empty: '{remote_path}'")

        if st.st_size > max_bytes:
            raise RemoteFileError(
                f"Remote file exceeds {max_bytes} bytes ({st.st_size} bytes): '{remote_path}'"
            )

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        fd = -1
        total_bytes = 0
        try:
            fd = os.open(local_dest, flags, mode)
            with os.fdopen(fd, "wb") as local_fh:
                fd = -1
                with sftp.open(remote_path, "rb") as remote_fh:
                    while True:
                        chunk = remote_fh.read(DOWNLOAD_CHUNK_BYTES)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            raise RemoteFileError(
                                f"Remote file exceeded {max_bytes} bytes during download: '{remote_path}'"
                            )
                        local_fh.write(chunk)
                local_fh.flush()
            if total_bytes == 0:
                _unlink_quietly(local_dest)
                raise RemoteFileError(
                    f"Remote file produced 0 bytes during download: '{remote_path}'"
                )
        except RemoteFileError:
            if fd != -1:
                os.close(fd)
            _unlink_quietly(local_dest)
            raise
        except (paramiko.SSHException, paramiko.SFTPError, OSError, EOFError) as exc:
            if fd != -1:
                os.close(fd)
            _unlink_quietly(local_dest)
            raise SSHTransferError(
                f"Failed downloading '{remote_path}': {exc}"
            ) from exc

        return total_bytes

    def fetch_cert_and_key(
        self,
        remote_dir: str,
        cert_name: str,
        key_name: str,
        stage_dir: Path,
        *,
        max_bytes: int = MAX_REMOTE_FILE_BYTES,
    ) -> tuple[Path, Path]:
        """Fetch both cert and key files into stage_dir."""
        staged_cert = stage_dir / cert_name
        staged_key = stage_dir / key_name

        remote_cert = posixpath.join(remote_dir, cert_name)
        remote_key = posixpath.join(remote_dir, key_name)

        self.download_file(
            remote_cert,
            staged_cert,
            mode=CERT_FILE_MODE,
            max_bytes=max_bytes,
        )
        self.download_file(
            remote_key,
            staged_key,
            mode=KEY_FILE_MODE,
            max_bytes=max_bytes,
        )
        return staged_cert, staged_key
