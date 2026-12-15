"""Unit tests for sync_sl.ssh_client."""

import io
import os
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import paramiko
import pytest

from sync_sl.models import DEFAULT_CONNECT_TIMEOUT, DEFAULT_SFTP_TIMEOUT
from sync_sl.ssh_client import (
    MAX_REMOTE_FILE_BYTES,
    RemoteFileError,
    RemoteSession,
    SSHTransferError,
)


def _make_mock_client() -> tuple[MagicMock, MagicMock, MagicMock]:
    client = MagicMock()
    sftp = MagicMock()
    channel = MagicMock()
    sftp.get_channel.return_value = channel
    client.open_sftp.return_value = sftp
    return client, sftp, channel


def test_remote_session_strict_auth_timeouts_and_cleanup() -> None:
    client, sftp, channel = _make_mock_client()

    with patch("sync_sl.ssh_client.paramiko.SSHClient", return_value=client):
        with RemoteSession(
            hostname="192.0.2.10",
            port=2222,
            username="deploy",
            key_filename="/root/.ssh/id_ed25519",
            known_hosts="/root/.ssh/known_hosts",
        ) as session:
            assert session is not None

    client.load_host_keys.assert_called_once_with("/root/.ssh/known_hosts")
    assert isinstance(
        client.set_missing_host_key_policy.call_args[0][0],
        paramiko.RejectPolicy,
    )
    client.connect.assert_called_once_with(
        hostname="192.0.2.10",
        port=2222,
        username="deploy",
        key_filename="/root/.ssh/id_ed25519",
        timeout=DEFAULT_CONNECT_TIMEOUT,
        banner_timeout=DEFAULT_CONNECT_TIMEOUT,
        auth_timeout=DEFAULT_CONNECT_TIMEOUT,
        allow_agent=False,
        look_for_keys=False,
    )
    channel.settimeout.assert_called_once_with(DEFAULT_SFTP_TIMEOUT)
    sftp.close.assert_called_once()
    client.close.assert_called_once()


def test_remote_session_cleans_up_on_errors() -> None:
    # Mid-block exception closes both SFTP and SSH
    client1, sftp1, _ = _make_mock_client()
    with patch("sync_sl.ssh_client.paramiko.SSHClient", return_value=client1):
        with pytest.raises(RuntimeError, match="mid-session"):
            with RemoteSession(
                hostname="192.0.2.10",
                port=22,
                username="deploy",
                key_filename="/k",
                known_hosts="/h",
            ):
                raise RuntimeError("mid-session")
    sftp1.close.assert_called_once()
    client1.close.assert_called_once()

    # open_sftp failure closes SSH client
    client2 = MagicMock()
    client2.open_sftp.side_effect = paramiko.SSHException("sftp disabled")
    with patch("sync_sl.ssh_client.paramiko.SSHClient", return_value=client2):
        with pytest.raises(SSHTransferError, match="sftp disabled"):
            with RemoteSession(
                hostname="192.0.2.10",
                port=22,
                username="deploy",
                key_filename="/k",
                known_hosts="/h",
            ):
                pass
    client2.close.assert_called_once()

    # Missing known_hosts raises clear SSHTransferError
    client3 = MagicMock()
    client3.load_host_keys.side_effect = FileNotFoundError("/missing/known_hosts")
    with patch("sync_sl.ssh_client.paramiko.SSHClient", return_value=client3):
        with pytest.raises(SSHTransferError, match="Required SSH file not found"):
            with RemoteSession(
                hostname="192.0.2.10",
                port=22,
                username="deploy",
                key_filename="/k",
                known_hosts="/missing/known_hosts",
            ):
                pass
    client3.close.assert_called_once()


def test_download_file_prechecks_toctou_cap_and_fetch_pair(tmp_path: Path) -> None:
    client, sftp, _ = _make_mock_client()

    with patch("sync_sl.ssh_client.paramiko.SSHClient", return_value=client):
        with RemoteSession(
            hostname="192.0.2.10",
            port=22,
            username="deploy",
            key_filename="/k",
            known_hosts="/h",
        ) as session:
            # Directory rejected
            sftp.stat.return_value = MagicMock(st_mode=stat.S_IFDIR | 0o755, st_size=4096)
            with pytest.raises(RemoteFileError, match="not a regular file"):
                session.download_file("/remote/dir", tmp_path / "out1")

            # Empty file rejected
            sftp.stat.return_value = MagicMock(st_mode=stat.S_IFREG | 0o644, st_size=0)
            with pytest.raises(RemoteFileError, match="empty"):
                session.download_file("/remote/empty", tmp_path / "out2")

            # Oversized stat rejected BEFORE opening remote file
            sftp.open.reset_mock()
            sftp.stat.return_value = MagicMock(
                st_mode=stat.S_IFREG | 0o644,
                st_size=MAX_REMOTE_FILE_BYTES + 1,
            )
            with pytest.raises(RemoteFileError, match="exceeds"):
                session.download_file("/remote/huge", tmp_path / "out3")
            sftp.open.assert_not_called()

            # TOCTOU oversized stream rejected & partial local file cleaned up
            sftp.stat.return_value = MagicMock(st_mode=stat.S_IFREG | 0o644, st_size=64)
            sftp.open.return_value = io.BytesIO(b"A" * 512)
            toctou_dest = tmp_path / "toctou.pem"
            with pytest.raises(RemoteFileError, match="exceeded 256 bytes during download"):
                session.download_file("/remote/growing", toctou_dest, max_bytes=256)
            assert not toctou_dest.exists()

            # Zero-byte actual stream rejected & local file cleaned up
            sftp.stat.return_value = MagicMock(st_mode=stat.S_IFREG | 0o644, st_size=64)
            sftp.open.return_value = io.BytesIO(b"")
            zero_dest = tmp_path / "zero.pem"
            with pytest.raises(RemoteFileError, match="produced 0 bytes"):
                session.download_file("/remote/truncated", zero_dest)
            assert not zero_dest.exists()

            # fetch_cert_and_key normalizes trailing slashes & writes with 0644 / 0600
            stage_dir = tmp_path / "stage"
            stage_dir.mkdir()
            remote_data = {
                "/etc/letsencrypt/live/example.com/fullchain.pem": b"CERT-BYTES",
                "/etc/letsencrypt/live/example.com/privkey.pem": b"KEY-BYTES",
            }
            sftp.stat.side_effect = lambda p: MagicMock(
                st_mode=stat.S_IFREG | 0o644, st_size=len(remote_data[p])
            )
            sftp.open.side_effect = lambda p, m: io.BytesIO(remote_data[p])

            cert_out, key_out = session.fetch_cert_and_key(
                "/etc/letsencrypt/live/example.com/",
                "fullchain.pem",
                "privkey.pem",
                stage_dir,
            )
            assert cert_out.read_bytes() == b"CERT-BYTES"
            assert key_out.read_bytes() == b"KEY-BYTES"
            assert stat.S_IMODE(os.stat(key_out).st_mode) == 0o600
