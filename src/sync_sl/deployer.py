"""Secure staging, idempotent SHA-256 change detection, atomic deployment, and rollback."""

import hashlib
import os
import secrets
import shlex
import stat
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from sync_sl.models import ProxyConfig

CERT_FILE_MODE = 0o644
KEY_FILE_MODE = 0o600
PROXY_DIR_MODE = 0o755
STAGING_DIR_MODE = 0o700


@dataclass(frozen=True)
class FileSnapshot:
    """Snapshot of a destination file prior to deployment for rollback."""

    path: Path
    existed: bool
    content: bytes | None = None
    mode: int | None = None
    uid: int | None = None
    gid: int | None = None


@dataclass(frozen=True)
class DeploymentBackup:
    """Backup of a domain's certificate and key pair prior to deployment."""

    cert: FileSnapshot
    key: FileSnapshot

    def restore(self) -> None:
        """Atomically restore the previous cert and key pair (or remove new files)."""
        directories: set[Path] = set()
        for snapshot in (self.cert, self.key):
            directories.add(snapshot.path.parent)
            if snapshot.existed and snapshot.content is not None:
                mode = snapshot.mode if snapshot.mode is not None else KEY_FILE_MODE
                tmp_path = _write_temp_file(
                    directory=snapshot.path.parent,
                    target_name=snapshot.path.name,
                    data=snapshot.content,
                    mode=mode,
                    uid=snapshot.uid,
                    gid=snapshot.gid,
                )
                try:
                    os.replace(tmp_path, snapshot.path)
                except BaseException:
                    _unlink_quietly(tmp_path)
                    raise
            else:
                snapshot.path.unlink(missing_ok=True)

        for directory in directories:
            _fsync_dir(directory)


@dataclass(frozen=True)
class DeployOutcome:
    """Outcome of deploying a cert and key pair to proxy_path."""

    changed: bool
    backup: DeploymentBackup | None = None
    permissions_repaired: bool = False


@contextmanager
def staging_directory(prefix: str = "sync-sl-") -> Iterator[Path]:
    """Create a private (0700) temporary directory that is always cleaned up."""
    with tempfile.TemporaryDirectory(prefix=prefix) as tmpdir:
        stage_path = Path(tmpdir)
        os.chmod(stage_path, STAGING_DIR_MODE)
        yield stage_path


def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str | None:
    """Return the hex SHA-256 digest of a regular file, or None if missing/non-regular."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    try:
        return sha256_bytes(path.read_bytes())
    except OSError:
        return None


def _pair_matches_on_disk(
    cert_bytes: bytes,
    key_bytes: bytes,
    cert_dst: Path,
    key_dst: Path,
) -> bool:
    """Check whether both destination files exist as regular files with matching SHA-256."""
    deployed_cert_hash = sha256_file(cert_dst)
    if deployed_cert_hash is None or deployed_cert_hash != sha256_bytes(cert_bytes):
        return False

    deployed_key_hash = sha256_file(key_dst)
    if deployed_key_hash is None or deployed_key_hash != sha256_bytes(key_bytes):
        return False

    return True


def _unlink_quietly(path: Path | None) -> None:
    if path is None:
        return
    with suppress(OSError):
        path.unlink(missing_ok=True)


def _fsync_dir(directory: Path) -> None:
    """Best-effort fsync on a directory for crash durability after os.replace()."""
    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    try:
        dir_fd = os.open(directory, dir_flags)
    except OSError:
        return
    try:
        with suppress(OSError):
            os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _snapshot_file(path: Path) -> FileSnapshot:
    """Capture content, mode, and ownership of an existing regular file."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return FileSnapshot(path=path, existed=False)

    if not stat.S_ISREG(st.st_mode):
        return FileSnapshot(path=path, existed=False)

    return FileSnapshot(
        path=path,
        existed=True,
        content=path.read_bytes(),
        mode=stat.S_IMODE(st.st_mode),
        uid=st.st_uid,
        gid=st.st_gid,
    )


def _write_temp_file(
    directory: Path,
    target_name: str,
    data: bytes,
    mode: int,
    uid: int | None = None,
    gid: int | None = None,
) -> Path:
    """Write data to a hidden 0600 temp file inside `directory` without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    tmp_path = directory / f".sync-sl-{target_name}-{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp_path, flags, KEY_FILE_MODE)
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1  # Ownership transferred to file object
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            if uid is not None and gid is not None and os.geteuid() == 0:
                os.fchown(handle.fileno(), uid, gid)
            os.fchmod(handle.fileno(), mode)
    except BaseException:
        if fd != -1:
            os.close(fd)
        _unlink_quietly(tmp_path)
        raise

    return tmp_path


def deploy_pair(
    staged_cert: Path,
    staged_key: Path,
    proxy_path: Path,
    cert_name: str,
    key_name: str,
    *,
    dry_run: bool = False,
) -> DeployOutcome:
    """Idempotently and atomically deploy a validated cert and key pair into `proxy_path`.

    - Compares SHA-256 digests against currently deployed files:
      * If bytes and permissions (0644/0600) both match, skips all disk writes.
      * If bytes match but permissions drifted, repairs permissions in place via chmod
        without rewriting contents or triggering a proxy reload.
    - When content changed (or files are new), creates hidden 0600 temp files inside
      `proxy_path`, preserves existing uid/gid when root, sets 0644/0600 + fsync, swaps
      atomically with `os.replace()`, and restores the snapshot if the second swap fails.
    """
    cert_bytes = staged_cert.read_bytes()
    key_bytes = staged_key.read_bytes()

    cert_dst = proxy_path / cert_name
    key_dst = proxy_path / key_name

    if _pair_matches_on_disk(cert_bytes, key_bytes, cert_dst, key_dst):
        cert_mode = stat.S_IMODE(os.lstat(cert_dst).st_mode)
        key_mode = stat.S_IMODE(os.lstat(key_dst).st_mode)
        repaired = False

        if cert_mode != CERT_FILE_MODE:
            if not dry_run:
                os.chmod(cert_dst, CERT_FILE_MODE)
            repaired = True

        if key_mode != KEY_FILE_MODE:
            if not dry_run:
                os.chmod(key_dst, KEY_FILE_MODE)
            repaired = True

        return DeployOutcome(
            changed=False,
            backup=None,
            permissions_repaired=repaired,
        )

    if dry_run:
        return DeployOutcome(
            changed=True,
            backup=None,
            permissions_repaired=False,
        )

    existed_before = proxy_path.exists()
    proxy_path.mkdir(mode=PROXY_DIR_MODE, parents=True, exist_ok=True)
    if not existed_before:
        os.chmod(proxy_path, PROXY_DIR_MODE)

    backup = DeploymentBackup(
        cert=_snapshot_file(cert_dst),
        key=_snapshot_file(key_dst),
    )

    cert_tmp: Path | None = None
    key_tmp: Path | None = None
    cert_replaced = False

    try:
        cert_tmp = _write_temp_file(
            directory=proxy_path,
            target_name=cert_name,
            data=cert_bytes,
            mode=CERT_FILE_MODE,
            uid=backup.cert.uid,
            gid=backup.cert.gid,
        )
        key_tmp = _write_temp_file(
            directory=proxy_path,
            target_name=key_name,
            data=key_bytes,
            mode=KEY_FILE_MODE,
            uid=backup.key.uid,
            gid=backup.key.gid,
        )

        os.replace(cert_tmp, cert_dst)
        cert_tmp = None
        cert_replaced = True

        os.replace(key_tmp, key_dst)
        key_tmp = None
    except BaseException:
        _unlink_quietly(cert_tmp)
        _unlink_quietly(key_tmp)
        if cert_replaced:
            backup.restore()
        raise

    _fsync_dir(proxy_path)
    return DeployOutcome(
        changed=True,
        backup=backup,
        permissions_repaired=False,
    )


class ProxyCommandError(Exception):
    """Raised when a reverse proxy test or reload command fails."""

    def __init__(
        self,
        *,
        stage: str,
        command: str,
        message: str,
        returncode: int | None = None,
        output: str = "",
        rollback_errors: tuple[str, ...] = (),
    ) -> None:
        self.stage = stage
        self.command = command
        self.returncode = returncode
        self.output = output
        self.rollback_errors = rollback_errors
        super().__init__(message)


@dataclass(frozen=True)
class ProxyReloadResult:
    """Outcome of executing configured reverse proxy test and reload commands."""

    tested: bool
    reloaded: bool


def _format_cmd_output(stdout: str | None, stderr: str | None) -> str:
    parts = [part.strip() for part in (stderr, stdout) if part and part.strip()]
    return "\n".join(parts)


def _run_proxy_command(stage: str, command: str, *, timeout: float) -> str:
    """Execute a proxy command safely using shlex.split() and shell=False."""
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        raise ProxyCommandError(
            stage=stage,
            command=command,
            message=f"Invalid proxy {stage} command syntax '{command}': {exc}",
        ) from exc

    if not argv:
        raise ProxyCommandError(
            stage=stage,
            command=command,
            message=f"Proxy {stage} command is empty.",
        )

    try:
        completed = subprocess.run(  # nosec B603
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
        output = _format_cmd_output(stdout, stderr)
        raise ProxyCommandError(
            stage=stage,
            command=command,
            message=f"Proxy {stage} command timed out after {timeout}s: '{command}'",
            output=output,
        ) from exc
    except OSError as exc:
        raise ProxyCommandError(
            stage=stage,
            command=command,
            message=f"Failed to execute proxy {stage} command '{command}': {exc}",
        ) from exc

    output = _format_cmd_output(completed.stdout, completed.stderr)
    if completed.returncode != 0:
        raise ProxyCommandError(
            stage=stage,
            command=command,
            message=(
                f"Proxy {stage} command failed with exit code {completed.returncode}: "
                f"'{command}'"
            ),
            returncode=completed.returncode,
            output=output,
        )
    return output


def rollback_deployments(
    backups: list[tuple[str, DeploymentBackup]],
) -> list[str]:
    """Restore all deployment backups in reverse order, returning any error messages."""
    rollback_errors: list[str] = []
    for domain, backup in reversed(backups):
        try:
            backup.restore()
        except OSError as exc:
            rollback_errors.append(f"{domain}: {exc}")
    return rollback_errors


def test_and_reload_proxy(
    proxy: ProxyConfig,
    backups: list[tuple[str, DeploymentBackup]],
) -> ProxyReloadResult:
    """Run configured proxy test_cmd (rolling back all backups on failure), then reload_cmd."""
    tested = False
    reloaded = False

    if proxy.test_cmd:
        try:
            _run_proxy_command("test", proxy.test_cmd, timeout=proxy.timeout)
        except ProxyCommandError as exc:
            rb_errors = rollback_deployments(backups)
            raise ProxyCommandError(
                stage="test",
                command=exc.command,
                message=str(exc),
                returncode=exc.returncode,
                output=exc.output,
                rollback_errors=tuple(rb_errors),
            ) from exc
        tested = True

    if proxy.reload_cmd:
        _run_proxy_command("reload", proxy.reload_cmd, timeout=proxy.timeout)
        reloaded = True

    return ProxyReloadResult(tested=tested, reloaded=reloaded)
