"""Integration tests for sync_sl.app CLI and sync_sl.ui rendering/logging."""

import io
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from sync_sl.app import (
    EXIT_CONFIG_ERROR,
    EXIT_DOMAIN_FAILURE,
    EXIT_INTERRUPTED,
    EXIT_OK,
    build_parser,
    main,
    run_sync,
)
from sync_sl.models import SyncResult, SyncStatus
from sync_sl.ssh_client import SSHTransferError
from sync_sl.ui import render_summary_table


def _run_cli(argv: list[str], *, no_color: bool = True) -> tuple[int, str]:
    buf = io.StringIO()
    console = Console(file=buf, no_color=no_color, width=140)
    args = build_parser().parse_args(argv)
    code = run_sync(args, console=console)
    return code, buf.getvalue()


def test_cli_help_version_and_mutually_exclusive_verbosity(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc_help:
        build_parser().parse_args(["--help"])
    assert exc_help.value.code == 0
    help_out = capsys.readouterr().out
    assert "--no-reload" in help_out
    assert "-t, --test-config" in help_out
    assert "--warn-days" in help_out
    assert "--log PATH" in help_out

    with pytest.raises(SystemExit) as exc_ver:
        build_parser().parse_args(["--version"])
    assert exc_ver.value.code == 0
    assert "sync-sl" in capsys.readouterr().out

    with pytest.raises(SystemExit) as exc_conflict:
        build_parser().parse_args(["--verbose", "--quiet"])
    assert exc_conflict.value.code == 2

    with pytest.raises(SystemExit) as exc_neg:
        build_parser().parse_args(["--warn-days", "-1"])
    assert exc_neg.value.code == 2


def test_missing_config_and_unknown_domain_fail_fast(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
) -> None:
    ssh_mock = MagicMock()
    with patch("sync_sl.ssh_client.paramiko.SSHClient", ssh_mock):
        code, _ = _run_cli(["--config", str(tmp_path / "missing.ini")])
    assert code == EXIT_CONFIG_ERROR
    ssh_mock.assert_not_called()

    key_path, known_hosts = ssh_files
    cfg = tmp_path / "config.ini"
    cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        f"[a.example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.1\n"
        f"port = 22\ntarget_path = /a\nproxy_path = {tmp_path / 'p1'}\n",
        encoding="utf-8",
    )
    with patch("sync_sl.ssh_client.paramiko.SSHClient", ssh_mock):
        code2, out2 = _run_cli(["--config", str(cfg), "--domain", "typo.example.com"])
    assert code2 == EXIT_CONFIG_ERROR
    assert "typo.example.com" in out2 and "a.example.com" in out2
    ssh_mock.assert_not_called()


def test_end_to_end_cli_flags_proxy_reload_rollback_and_logging(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
    cert_factory: Any,
    mock_sftp_client_factory: Any,
) -> None:
    key_path, known_hosts = ssh_files
    p1 = tmp_path / "p1"
    p2 = tmp_path / "p2"
    p3 = tmp_path / "p3"

    cfg = tmp_path / "config.ini"
    cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Proxy]\ntest_cmd = nginx -t\nreload_cmd = systemctl reload nginx\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        f"[a.example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.1\nport = 22\ntarget_path = /a\nproxy_path = {p1}\n"
        f"[b.example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.2\nport = 22\ntarget_path = /b\nproxy_path = {p2}\n"
        f"[c.example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.3\nport = 22\ntarget_path = /c\nproxy_path = {p3}\n",
        encoding="utf-8",
    )

    cert_a_80, key_a_80 = cert_factory.make_bundle("a.example.com", days_after=80)
    cert_a_60, key_a_60 = cert_factory.make_bundle("a.example.com", days_after=60)
    cert_a_95, key_a_95 = cert_factory.make_bundle("a.example.com", days_after=95)
    cert_b_10, key_b_10 = cert_factory.make_bundle("b.example.com", days_after=10)

    remote_files: dict[str, bytes] = {
        "/a/fullchain.pem": cert_a_80,
        "/a/privkey.pem": key_a_80,
        "/b/fullchain.pem": cert_b_10,
        "/b/privkey.pem": key_b_10,
        "/c/fullchain.pem": cert_a_80,  # hostname mismatch for c.example.com
        "/c/privkey.pem": key_a_80,
    }
    client_factory = mock_sftp_client_factory(remote_files)

    # 1. --dry-run + --domain + --no-color -> no files written, no proxy commands, zero ANSI
    proxy_mock = MagicMock(return_value=MagicMock(returncode=0, stdout="", stderr=""))
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", proxy_mock
    ):
        code, out = _run_cli(["--config", str(cfg), "--domain", "a.example.com", "--dry-run", "--no-color"])
    assert code == EXIT_OK
    assert not p1.exists() and not p2.exists()
    assert "Would update" in out and "\x1b[" not in out
    assert "would run configured [Proxy]" in out
    proxy_mock.assert_not_called()

    # 1b. --dry-run + --no-reload notes reload is skipped
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", proxy_mock
    ):
        code_dnr, out_dnr = _run_cli(
            ["--config", str(cfg), "--domain", "a.example.com", "--dry-run", "--no-reload", "--no-color"]
        )
    assert code_dnr == EXIT_OK
    assert "would run configured [Proxy]" not in out_dnr
    assert "skipping [Proxy]" in out_dnr
    proxy_mock.assert_not_called()

    # 2. --no-reload deploys files but skips proxy test/reload
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", proxy_mock
    ):
        code, out = _run_cli(["--config", str(cfg), "--domain", "a.example.com", "--no-reload"])
    assert code == EXIT_OK and (p1 / "fullchain.pem").read_bytes() == cert_a_80
    assert "--no-reload" in out
    proxy_mock.assert_not_called()

    # 3. Unchanged run skips proxy commands; --quiet + --log creates nested dirs & stays silent on stdout
    log_path = tmp_path / "nested" / "logs" / "sync.log"
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", proxy_mock
    ):
        code, out = _run_cli(
            [
                "--config",
                str(cfg),
                "--domain",
                "A.EXAMPLE.COM",  # case-insensitive domain matching
                "--quiet",
                "--log",
                str(log_path),
            ]
        )
    assert code == EXIT_OK
    assert out.strip() == ""
    log_text = log_path.read_text(encoding="utf-8")
    assert "[INFO]" in log_text and "a.example.com" in log_text and "\x1b[" not in log_text
    proxy_mock.assert_not_called()

    # 4. Anti-downgrade blocked without --force (exit 1), allowed with --force (exit 0 + proxy reloaded)
    remote_files["/a/fullchain.pem"] = cert_a_60
    remote_files["/a/privkey.pem"] = key_a_60
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", proxy_mock
    ):
        code_blk, out_blk = _run_cli(["--config", str(cfg), "--domain", "a.example.com"])
    assert code_blk == EXIT_DOMAIN_FAILURE and "Anti-downgrade" in out_blk
    proxy_mock.assert_not_called()

    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", proxy_mock
    ):
        code_frc, _ = _run_cli(["--config", str(cfg), "--domain", "a.example.com", "--force"])
    assert code_frc == EXIT_OK
    assert (p1 / "fullchain.pem").read_bytes() == cert_a_60
    assert [c.args[0] for c in proxy_mock.call_args_list] == [
        ["nginx", "-t"],
        ["systemctl", "reload", "nginx"],
    ]

    # 5. Failing proxy test_cmd on renewal rolls back a.example.com and marks summary row Failed (exit 1)
    remote_files["/a/fullchain.pem"] = cert_a_95
    remote_files["/a/privkey.pem"] = key_a_95
    fail_test = MagicMock(return_value=MagicMock(returncode=1, stdout="", stderr="nginx: syntax error"))
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", fail_test
    ):
        code_rb, out_rb = _run_cli(["--config", str(cfg), "--domain", "a.example.com"])
    assert code_rb == EXIT_DOMAIN_FAILURE
    assert (p1 / "fullchain.pem").read_bytes() == cert_a_60
    assert "Rolled back: proxy test failed" in out_rb

    # 6. Passing proxy test_cmd + failing reload_cmd keeps renewed cert on disk (exit 1)
    def fail_reload(argv: list[str], **kwargs: Any) -> MagicMock:
        if argv == ["nginx", "-t"]:
            return MagicMock(returncode=0, stdout="", stderr="")
        return MagicMock(returncode=1, stdout="", stderr="reload failed")

    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", side_effect=fail_reload
    ):
        code_rl, out_rl = _run_cli(["--config", str(cfg), "--domain", "a.example.com"])
    assert code_rl == EXIT_DOMAIN_FAILURE
    assert (p1 / "fullchain.pem").read_bytes() == cert_a_95
    assert "remain deployed on disk" in out_rl

    # 7. --quiet preserves warnings (expiring soon on b.example.com) and hides summary table
    proxy_mock.reset_mock()
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", proxy_mock
    ):
        code_qw, out_qw = _run_cli(["--config", str(cfg), "--domain", "b.example.com", "--quiet"])
    assert code_qw == EXIT_OK
    assert "expires soon" in out_qw and "Sync_SL Summary" not in out_qw

    # 8. Mixed run with invalid domain c.example.com exits 1 with accurate table
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory), patch(
        "sync_sl.deployer.subprocess.run", proxy_mock
    ):
        code_mix, out_mix = _run_cli(["--config", str(cfg), "--verbose"])
    assert code_mix == EXIT_DOMAIN_FAILURE
    assert not p3.exists()
    assert "0 updated, 2 unchanged, 1 failed" in out_mix


def test_ssh_transfer_error_and_summary_table_rendering(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
) -> None:
    key_path, known_hosts = ssh_files
    cfg = tmp_path / "config.ini"
    cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        f"[down.example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.9\n"
        f"port = 22\ntarget_path = /a\nproxy_path = {tmp_path / 'down'}\n",
        encoding="utf-8",
    )

    with patch("sync_sl.app.RemoteSession", side_effect=SSHTransferError("connection timed out")):
        code, out = _run_cli(["--config", str(cfg)])
    assert code == EXIT_DOMAIN_FAILURE
    assert "connection timed out" in out

    # Directly verify all SyncStatus variants in ui.render_summary_table
    buf = io.StringIO()
    console = Console(file=buf, no_color=True, width=120)
    render_summary_table(
        console,
        [
            SyncResult("a.com", "Certbot", SyncStatus.UPDATED, 60, "Deployed"),
            SyncResult("b.com", "Forge", SyncStatus.UNCHANGED, 1, "Unchanged"),
            SyncResult("c.com", "Forge", SyncStatus.SKIPPED, None, "Skipped"),
            SyncResult("d.com", "Certbot", SyncStatus.FAILED, None, "Error"),
        ],
    )
    rendered = buf.getvalue()
    assert "1 day" in rendered and "1 skipped" in rendered and "1 failed" in rendered


def test_config_test_flag_warn_days_empty_domains_log_error_and_ctrl_c(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
    cert_factory: Any,
    mock_sftp_client_factory: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_path, known_hosts = ssh_files
    p1 = tmp_path / "p1"
    cfg = tmp_path / "config.ini"
    cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Proxy]\ntest_cmd = nginx -t\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        f"[example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.1\n"
        f"port = 22\ntarget_path = /a\nproxy_path = {p1}\n",
        encoding="utf-8",
    )

    # 1. -t validates without any SSH calls and writes to --log when provided
    ssh_mock = MagicMock()
    test_log = tmp_path / "test_config.log"
    with patch("sync_sl.ssh_client.paramiko.SSHClient", ssh_mock):
        code_t, out_t = _run_cli(["-t", "--config", str(cfg), "--log", str(test_log)])
    assert code_t == EXIT_OK
    assert "Configuration OK" in out_t and "1 domain" in out_t and "proxy configured" in out_t
    assert "Configuration OK" in test_log.read_text(encoding="utf-8")
    ssh_mock.assert_not_called()

    # -t --quiet suppresses OK line
    with patch("sync_sl.ssh_client.paramiko.SSHClient", ssh_mock):
        code_tq, out_tq = _run_cli(["-t", "--quiet", "--config", str(cfg)])
    assert code_tq == EXIT_OK and out_tq.strip() == ""

    # -t with unknown domain exits 2
    with patch("sync_sl.ssh_client.paramiko.SSHClient", ssh_mock):
        code_tu, _ = _run_cli(["-t", "--config", str(cfg), "-d", "nope.com"])
    assert code_tu == EXIT_CONFIG_ERROR

    # 2. --warn-days 30 warns on a 20-day cert (which wouldn't warn under default 14)
    cert_20, key_20 = cert_factory.make_bundle("example.com", days_after=20)
    client_factory = mock_sftp_client_factory(
        {"/a/fullchain.pem": cert_20, "/a/privkey.pem": key_20}
    )
    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=client_factory):
        code_w, out_w = _run_cli(
            ["--config", str(cfg), "--dry-run", "--warn-days", "30"]
        )
    assert code_w == EXIT_OK and "expires soon" in out_w

    # 3. 0-domain config skips empty summary table
    empty_cfg = tmp_path / "empty.ini"
    empty_cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n",
        encoding="utf-8",
    )
    code_e, out_e = _run_cli(["--config", str(empty_cfg)])
    assert code_e == EXIT_OK
    assert "No domain sections configured" in out_e
    assert "Sync_SL Summary" not in out_e

    # 4. --log open error (pointing to a directory) writes to stderr with markup=False and exits 2
    code_log_err, out_log_err = _run_cli(["--config", str(cfg), "--log", str(tmp_path)])
    assert code_log_err == EXIT_CONFIG_ERROR
    assert out_log_err == ""
    err_out = capsys.readouterr().err
    assert "Cannot open log file" in err_out

    # 5. KeyboardInterrupt caught cleanly in main() returning 130
    with patch("sync_sl.app.run_sync", side_effect=KeyboardInterrupt):
        code_int = main(["--config", str(cfg), "--no-color"])
    assert code_int == EXIT_INTERRUPTED
    assert "Aborted by user." in capsys.readouterr().err


def test_ssh_connection_reuse_per_host_and_error_isolation(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
    cert_factory: Any,
    mock_sftp_client_factory: Any,
) -> None:
    key_path, known_hosts = ssh_files
    p1 = tmp_path / "s1"
    p2 = tmp_path / "s2"
    p3 = tmp_path / "s3"
    p4 = tmp_path / "s4"

    # Three domains share 192.0.2.50:22 as deploy; one domain is on 192.0.2.60:22
    cfg = tmp_path / "reuse.ini"
    cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        f"[s1.example.com]\nserver = Certbot\nuser = deploy\nip = 192.0.2.50\nport = 22\ntarget_path = /s1\nproxy_path = {p1}\n"
        f"[missing.example.com]\nserver = Certbot\nuser = deploy\nip = 192.0.2.50\nport = 22\ntarget_path = /missing\nproxy_path = {p2}\n"
        f"[s2.example.com]\nserver = Certbot\nuser = deploy\nip = 192.0.2.50\nport = 22\ntarget_path = /s2\nproxy_path = {p3}\n"
        f"[other.example.com]\nserver = Certbot\nuser = deploy\nip = 192.0.2.60\nport = 22\ntarget_path = /other\nproxy_path = {p4}\n",
        encoding="utf-8",
    )

    c1, k1 = cert_factory.make_bundle("s1.example.com", days_after=60)
    c2, k2 = cert_factory.make_bundle("s2.example.com", days_after=60)
    c4, k4 = cert_factory.make_bundle("other.example.com", days_after=60)
    remote_files = {
        "/s1/fullchain.pem": c1,
        "/s1/privkey.pem": k1,
        "/s2/fullchain.pem": c2,
        "/s2/privkey.pem": k2,
        "/other/fullchain.pem": c4,
        "/other/privkey.pem": k4,
    }
    base_factory = mock_sftp_client_factory(remote_files)
    created_clients: list[MagicMock] = []

    def tracking_factory() -> MagicMock:
        client = base_factory()
        created_clients.append(client)
        return client

    with patch("sync_sl.ssh_client.paramiko.SSHClient", side_effect=tracking_factory):
        code, out = _run_cli(["--config", str(cfg)])

    # 4 domains across 2 distinct hosts -> exactly 2 SSH sessions opened & closed!
    assert len(created_clients) == 2
    for client in created_clients:
        client.connect.assert_called_once()
        client.close.assert_called_once()

    # missing.example.com failed with RemoteFileError without interrupting s1 or s2 on the same session!
    assert code == EXIT_DOMAIN_FAILURE
    assert (p1 / "fullchain.pem").read_bytes() == c1
    assert not p2.exists()
    assert (p3 / "fullchain.pem").read_bytes() == c2
    assert (p4 / "fullchain.pem").read_bytes() == c4
    assert "3 updated, 0 unchanged, 1 failed" in out

    # Connection failure to shared host attempts connect ONLY once and marks all domains on that host failed
    connect_attempts = 0

    def failing_session(*args: Any, **kwargs: Any) -> Any:
        nonlocal connect_attempts
        connect_attempts += 1
        raise SSHTransferError("host unreachable")

    with patch("sync_sl.app.RemoteSession", side_effect=failing_session):
        code_fail, out_fail = _run_cli(["--config", str(cfg), "-d", "s1.example.com", "-d", "s2.example.com"])

    assert connect_attempts == 1
    assert code_fail == EXIT_DOMAIN_FAILURE
    assert "0 updated, 0 unchanged, 2 failed" in out_fail
