"""Unit tests for sync_sl.deployer."""

import os
import stat
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from sync_sl import deployer
from sync_sl.deployer import (
    CERT_FILE_MODE,
    KEY_FILE_MODE,
    PROXY_DIR_MODE,
    STAGING_DIR_MODE,
    DeployOutcome,
    ProxyCommandError,
    ProxyReloadResult,
    deploy_pair,
    staging_directory,
)
from sync_sl.models import ProxyConfig


def test_staging_directory_mode_and_guaranteed_cleanup() -> None:
    with staging_directory() as stage_dir:
        captured = stage_dir
        assert stage_dir.is_dir()
        assert stat.S_IMODE(os.stat(stage_dir).st_mode) == STAGING_DIR_MODE
    assert not captured.exists()

    captured_err: Path | None = None
    with pytest.raises(RuntimeError, match="boom"):
        with staging_directory() as stage_dir:
            captured_err = stage_dir
            (stage_dir / "privkey.pem").write_text("SECRET", encoding="utf-8")
            raise RuntimeError("boom")
    assert captured_err is not None and not captured_err.exists()


def test_deploy_pair_atomic_flags_permissions_and_idempotency(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    staged_cert = stage / "fullchain.pem"
    staged_key = stage / "privkey.pem"
    staged_cert.write_bytes(b"CERT-V1")
    staged_key.write_bytes(b"KEY-V1")

    proxy_dir = tmp_path / "ssl" / "example.com"

    # Dry-run does not create proxy_path
    dry_out = deploy_pair(
        staged_cert, staged_key, proxy_dir, "fullchain.pem", "privkey.pem", dry_run=True
    )
    assert dry_out == DeployOutcome(changed=True, backup=None, permissions_repaired=False)
    assert not proxy_dir.exists()

    # Real deploy creates temp files with 0600 + O_CREAT + O_EXCL + O_NOFOLLOW
    real_open = os.open
    open_calls: list[tuple[str, int, int]] = []

    def spy_open(path: Any, flags: int, mode: int = 0o777, *args: Any, **kwargs: Any) -> int:
        if str(path).endswith(".tmp"):
            open_calls.append((str(path), flags, mode))
        return real_open(path, flags, mode, *args, **kwargs)

    with patch("sync_sl.deployer.os.open", side_effect=spy_open):
        out1 = deploy_pair(staged_cert, staged_key, proxy_dir, "fullchain.pem", "privkey.pem")

    assert out1.changed is True and out1.backup is not None and out1.permissions_repaired is False
    assert stat.S_IMODE(os.stat(proxy_dir).st_mode) == PROXY_DIR_MODE
    assert stat.S_IMODE(os.lstat(proxy_dir / "fullchain.pem").st_mode) == CERT_FILE_MODE
    assert stat.S_IMODE(os.lstat(proxy_dir / "privkey.pem").st_mode) == KEY_FILE_MODE
    assert sorted(p.name for p in proxy_dir.iterdir()) == ["fullchain.pem", "privkey.pem"]
    assert len(open_calls) == 2
    for _, flags, mode in open_calls:
        assert mode == 0o600
        assert flags & os.O_CREAT
        assert flags & os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            assert flags & os.O_NOFOLLOW

    # Identical second deploy skips all writes (inodes & mtimes preserved)
    cert_stat_1 = os.lstat(proxy_dir / "fullchain.pem")
    key_stat_1 = os.lstat(proxy_dir / "privkey.pem")
    out2 = deploy_pair(staged_cert, staged_key, proxy_dir, "fullchain.pem", "privkey.pem")
    assert out2 == DeployOutcome(changed=False, backup=None, permissions_repaired=False)
    assert (os.lstat(proxy_dir / "fullchain.pem").st_ino, os.lstat(proxy_dir / "fullchain.pem").st_mtime_ns) == (
        cert_stat_1.st_ino,
        cert_stat_1.st_mtime_ns,
    )
    assert (os.lstat(proxy_dir / "privkey.pem").st_ino, os.lstat(proxy_dir / "privkey.pem").st_mtime_ns) == (
        key_stat_1.st_ino,
        key_stat_1.st_mtime_ns,
    )

    # Permission drift repaired in place (inode preserved, changed=False)
    os.chmod(proxy_dir / "privkey.pem", 0o644)
    dry_perm = deploy_pair(
        staged_cert, staged_key, proxy_dir, "fullchain.pem", "privkey.pem", dry_run=True
    )
    assert dry_perm == DeployOutcome(changed=False, backup=None, permissions_repaired=True)
    assert stat.S_IMODE(os.lstat(proxy_dir / "privkey.pem").st_mode) == 0o644

    out3 = deploy_pair(staged_cert, staged_key, proxy_dir, "fullchain.pem", "privkey.pem")
    assert out3 == DeployOutcome(changed=False, backup=None, permissions_repaired=True)
    assert stat.S_IMODE(os.lstat(proxy_dir / "privkey.pem").st_mode) == KEY_FILE_MODE
    assert os.lstat(proxy_dir / "privkey.pem").st_ino == key_stat_1.st_ino

    # Single-file cert renewal triggers full atomic redeploy with backup
    staged_cert.write_bytes(b"CERT-V2")
    out4 = deploy_pair(staged_cert, staged_key, proxy_dir, "fullchain.pem", "privkey.pem")
    assert out4.changed is True and out4.backup is not None
    assert out4.backup.cert.content == b"CERT-V1"
    assert (proxy_dir / "fullchain.pem").read_bytes() == b"CERT-V2"


def test_partial_swap_failure_rolls_back_existing_and_fresh_pairs(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "server.crt").write_bytes(b"NEW-CERT")
    (stage / "server.key").write_bytes(b"NEW-KEY")

    # Overwriting existing pair
    proxy_existing = tmp_path / "existing"
    proxy_existing.mkdir()
    (proxy_existing / "server.crt").write_bytes(b"OLD-CERT")
    os.chmod(proxy_existing / "server.crt", 0o644)
    (proxy_existing / "server.key").write_bytes(b"OLD-KEY")
    os.chmod(proxy_existing / "server.key", 0o600)

    real_replace = os.replace
    calls = 0

    def fail_second_replace(src: Any, dst: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated key swap failure")
        real_replace(src, dst)

    with patch("sync_sl.deployer.os.replace", side_effect=fail_second_replace):
        with pytest.raises(OSError, match="simulated key swap failure"):
            deploy_pair(
                stage / "server.crt",
                stage / "server.key",
                proxy_existing,
                "server.crt",
                "server.key",
            )

    assert (proxy_existing / "server.crt").read_bytes() == b"OLD-CERT"
    assert (proxy_existing / "server.key").read_bytes() == b"OLD-KEY"
    assert sorted(p.name for p in proxy_existing.iterdir()) == ["server.crt", "server.key"]

    # Brand-new proxy_path (orphan cert removed on rollback)
    proxy_fresh = tmp_path / "fresh"
    calls = 0
    with patch("sync_sl.deployer.os.replace", side_effect=fail_second_replace):
        with pytest.raises(OSError, match="simulated key swap failure"):
            deploy_pair(
                stage / "server.crt",
                stage / "server.key",
                proxy_fresh,
                "server.crt",
                "server.key",
            )
    assert list(proxy_fresh.iterdir()) == []


def test_proxy_test_reload_timeout_and_rollback(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "c.pem").write_bytes(b"NEW-CERT")
    (stage / "k.pem").write_bytes(b"NEW-KEY")

    p_existing = tmp_path / "existing"
    p_existing.mkdir()
    (p_existing / "c.pem").write_bytes(b"OLD-CERT")
    os.chmod(p_existing / "c.pem", 0o644)
    (p_existing / "k.pem").write_bytes(b"OLD-KEY")
    os.chmod(p_existing / "k.pem", 0o600)
    p_fresh = tmp_path / "fresh"

    out_ex = deploy_pair(stage / "c.pem", stage / "k.pem", p_existing, "c.pem", "k.pem")
    out_fr = deploy_pair(stage / "c.pem", stage / "k.pem", p_fresh, "c.pem", "k.pem")
    assert out_ex.backup is not None and out_fr.backup is not None
    backups = [("existing.com", out_ex.backup), ("fresh.com", out_fr.backup)]

    proxy = ProxyConfig(test_cmd="nginx -t", reload_cmd="systemctl reload nginx", timeout=15.0)

    # 1. test_cmd fails -> rolls back both domains, never invokes reload_cmd
    invoked: list[list[str]] = []

    def fail_test(argv: list[str], **kwargs: Any) -> MagicMock:
        invoked.append(argv)
        assert kwargs["shell"] is False
        assert kwargs["timeout"] == 15.0
        return MagicMock(returncode=1, stdout="", stderr="nginx: [emerg] invalid cert")

    with patch("sync_sl.deployer.subprocess.run", side_effect=fail_test):
        with pytest.raises(ProxyCommandError) as exc_info:
            deployer.test_and_reload_proxy(proxy, backups)

    assert exc_info.value.stage == "test"
    assert exc_info.value.returncode == 1
    assert "invalid cert" in exc_info.value.output
    assert invoked == [["nginx", "-t"]]
    assert (p_existing / "c.pem").read_bytes() == b"OLD-CERT"
    assert list(p_fresh.iterdir()) == []

    # 2. test_cmd timeout -> rolls back
    out_ex2 = deploy_pair(stage / "c.pem", stage / "k.pem", p_existing, "c.pem", "k.pem")
    assert out_ex2.backup is not None
    with patch(
        "sync_sl.deployer.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=["nginx", "-t"], timeout=15.0),
    ):
        with pytest.raises(ProxyCommandError, match="timed out"):
            deployer.test_and_reload_proxy(proxy, [("existing.com", out_ex2.backup)])
    assert (p_existing / "c.pem").read_bytes() == b"OLD-CERT"

    # 3. Missing binary -> raises ProxyCommandError and rolls back
    out_ex3 = deploy_pair(stage / "c.pem", stage / "k.pem", p_existing, "c.pem", "k.pem")
    assert out_ex3.backup is not None
    with patch("sync_sl.deployer.subprocess.run", side_effect=FileNotFoundError("nginx")):
        with pytest.raises(ProxyCommandError, match="Failed to execute"):
            deployer.test_and_reload_proxy(proxy, [("existing.com", out_ex3.backup)])
    assert (p_existing / "c.pem").read_bytes() == b"OLD-CERT"

    # 4. test_cmd passes, reload_cmd fails -> verified certs KEPT on disk
    out_ex4 = deploy_pair(stage / "c.pem", stage / "k.pem", p_existing, "c.pem", "k.pem")
    assert out_ex4.backup is not None

    def fail_reload(argv: list[str], **kwargs: Any) -> MagicMock:
        if argv == ["nginx", "-t"]:
            return MagicMock(returncode=0, stdout="", stderr="ok")
        return MagicMock(returncode=1, stdout="", stderr="nginx.service not active")

    with patch("sync_sl.deployer.subprocess.run", side_effect=fail_reload):
        with pytest.raises(ProxyCommandError) as exc_info2:
            deployer.test_and_reload_proxy(proxy, [("existing.com", out_ex4.backup)])
    assert exc_info2.value.stage == "reload"
    assert (p_existing / "c.pem").read_bytes() == b"NEW-CERT"

    # 5. Happy path
    with patch(
        "sync_sl.deployer.subprocess.run",
        return_value=MagicMock(returncode=0, stdout="ok", stderr=""),
    ):
        result = deployer.test_and_reload_proxy(proxy, [("existing.com", out_ex4.backup)])
    assert result == ProxyReloadResult(tested=True, reloaded=True)
