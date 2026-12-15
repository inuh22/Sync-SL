"""Unit tests for sync_sl.ini_parser."""

import os
from pathlib import Path

import pytest

from sync_sl.ini_parser import ConfigError, load_config
from sync_sl.models import AppConfig, DomainConfig, ServerTemplate, SSHConfig


def test_load_example_config_without_ssh_file_checks() -> None:
    cfg = load_config("config.ini.example", check_ssh_files=False)
    assert isinstance(cfg, AppConfig)
    assert isinstance(cfg.ssh, SSHConfig)
    assert set(cfg.templates) == {"Forge", "Certbot"}
    assert len(cfg.domains) == 2
    assert cfg.domains[0].domain == "example.com"
    assert cfg.domains[0].template == ServerTemplate("Certbot", "fullchain.pem", "privkey.pem")
    assert cfg.domains[1].domain == "example.ph"
    assert cfg.domains[1].template == ServerTemplate("Forge", "server.crt", "server.key")


def test_custom_template_wildcard_domain_and_proxy(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
) -> None:
    key_path, known_hosts = ssh_files
    cfg_file = tmp_path / "config.ini"
    cfg_file.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\ntimeout = 12.5\n"
        '[Proxy]\ntest_cmd = haproxy -c -f "/etc/haproxy/my haproxy.cfg"\n'
        "reload_cmd = systemctl reload haproxy\ntimeout = 45\n"
        "[Caddy]\ncert = cert.crt\nkey = cert.key\n"
        "[*.example.com]\nserver = Caddy\nuser = deploy\nip = web01.internal\n"
        "port = 2222\ntarget_path = /var/lib/caddy/certs/\n"
        "proxy_path = /etc/nginx/ssl/wildcard/\n",
        encoding="utf-8",
    )

    app_cfg = load_config(cfg_file)
    assert app_cfg.warnings == ()
    assert app_cfg.ssh.connect_timeout == 12.5
    assert app_cfg.ssh.sftp_timeout == 12.5
    assert app_cfg.proxy is not None
    assert app_cfg.proxy.timeout == 45.0
    assert "my haproxy.cfg" in (app_cfg.proxy.test_cmd or "")
    assert len(app_cfg.domains) == 1

    domain_cfg = app_cfg.domains[0]
    assert isinstance(domain_cfg, DomainConfig)
    assert domain_cfg.domain == "*.example.com"
    assert domain_cfg.server == "Caddy"
    assert domain_cfg.template == ServerTemplate("Caddy", "cert.crt", "cert.key")
    assert domain_cfg.host == "web01.internal"
    assert domain_cfg.port == 2222
    assert domain_cfg.target_path == "/var/lib/caddy/certs"
    assert domain_cfg.proxy_path == Path("/etc/nginx/ssl/wildcard")


def test_permissive_ssh_key_emits_warning_and_missing_known_hosts_fails(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
) -> None:
    key_path, known_hosts = ssh_files
    os.chmod(key_path, 0o644)

    cfg_file = tmp_path / "config.ini"
    cfg_file.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        "[example.com]\nserver = Certbot\nuser = deploy\nip = 192.0.2.1\n"
        "port = 22\ntarget_path = /etc/letsencrypt/live/example.com\n"
        "proxy_path = /etc/nginx/ssl/example.com\n",
        encoding="utf-8",
    )

    cfg = load_config(cfg_file)
    assert len(cfg.warnings) == 1
    assert "0o644" in cfg.warnings[0] and "0o600" in cfg.warnings[0]

    known_hosts.unlink()
    with pytest.raises(ConfigError) as exc_info:
        load_config(cfg_file)
    assert any("known_hosts file not found" in err for err in exc_info.value.errors)


def test_permission_error_on_locked_ssh_directory_returns_clean_config_error(
    tmp_path: Path,
) -> None:
    if os.geteuid() == 0:
        pytest.skip("Root bypasses directory 0000 permission checks")

    locked_dir = tmp_path / "locked"
    locked_dir.mkdir()
    secret_key = locked_dir / "id_ed25519"
    secret_kh = locked_dir / "known_hosts"
    secret_key.write_text("KEY", encoding="utf-8")
    secret_kh.write_text("KH", encoding="utf-8")
    os.chmod(locked_dir, 0o000)

    try:
        cfg_file = tmp_path / "config.ini"
        cfg_file.write_text(
            f"[SSH]\nlocation = {secret_key}\nknown_host = {secret_kh}\n"
            "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError) as exc_info:
            load_config(cfg_file)
        joined = "\n".join(exc_info.value.errors).lower()
        assert "permission denied" in joined
        assert "sudo sync-sl" in joined
    finally:
        os.chmod(locked_dir, 0o700)


def test_aggregated_preflight_errors_collected_in_single_pass(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "bad.ini"
    bad_cfg.write_text(
        "[SSH]\nlocation = /nonexistent/key\nknown_host = /nonexistent/known_hosts\ntimeout = -5\n"
        '[Proxy]\ntest_cmd = nginx -t "unclosed\ntimeout = 0\n'
        "[Forge]\ncrt = server.crt\nfullchain = server.key\n"
        "[BrokenTemplate]\ncert = ../evil.crt\nkey = \n"
        "[bad..domain]\nserver = Apache\nuser = \nip = not a host\nport = 70000\n"
        "target_path = relative/dir\nproxy_path = /etc/nginx/../ssl\n"
        "[*.*.example.com]\nserver = MissingTpl\nuser = root\nip = 192.0.2.1\nport = 22\n"
        "target_path = /a\nproxy_path = /b\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_cfg)

    joined = "\n".join(exc_info.value.errors)
    expected_snippets = [
        "invalid 'timeout'",
        "private key file not found",
        "known_hosts file not found",
        "invalid 'test_cmd' syntax",
        "[Proxy] invalid 'timeout'",
        "uses legacy keys 'crt', 'fullchain'",
        "invalid 'cert' filename '../evil.crt'",
        "missing required key 'key'",
        "[bad..domain] invalid domain name",
        "missing or empty field 'user'",
        "unknown server template 'Apache'",
        "invalid host/IP 'not a host'",
        "invalid port '70000'",
        "invalid target_path 'relative/dir'",
        "invalid proxy_path '/etc/nginx/../ssl'",
        "[*.*.example.com] invalid domain name",
    ]
    for snippet in expected_snippets:
        assert snippet in joined, f"Missing expected error: {snippet}\nGot:\n{joined}"


def test_missing_config_file_and_empty_domains_warning(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
) -> None:
    with pytest.raises(ConfigError):
        load_config(tmp_path / "does_not_exist.ini")

    key_path, known_hosts = ssh_files
    empty_domains_cfg = tmp_path / "empty_domains.ini"
    empty_domains_cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n",
        encoding="utf-8",
    )
    cfg = load_config(empty_domains_cfg)
    assert cfg.domains == []
    assert any("No domain sections" in w for w in cfg.warnings)


def test_case_insensitive_reserved_sections_and_duplicate_rejection(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
) -> None:
    key_path, known_hosts = ssh_files
    lower_cfg = tmp_path / "lower.ini"
    lower_cfg.write_text(
        f"[ssh]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[proxy]\ntest_cmd = nginx -t\nreload_cmd = systemctl reload nginx\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        "[example.com]\nserver = Certbot\nuser = deploy\nip = 192.0.2.1\n"
        "port = 22\ntarget_path = /etc/letsencrypt/live/example.com\n"
        "proxy_path = /etc/nginx/ssl/example.com\n",
        encoding="utf-8",
    )
    cfg = load_config(lower_cfg)
    assert cfg.ssh.key_path == key_path
    assert cfg.proxy is not None and cfg.proxy.test_cmd == "nginx -t"
    assert len(cfg.domains) == 1

    dup_cfg = tmp_path / "dup.ini"
    dup_cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        f"[ssh]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(dup_cfg)
    assert any("Duplicate [SSH] sections" in err for err in exc_info.value.errors)


def test_identical_template_cert_key_and_destination_collisions(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
) -> None:
    key_path, known_hosts = ssh_files

    # Identical cert and key filename in template rejected
    same_name_cfg = tmp_path / "same.ini"
    same_name_cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[BadTpl]\ncert = fullchain.pem\nkey = fullchain.pem\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError) as exc_same:
        load_config(same_name_cfg)
    assert any("cannot use the same filename" in err for err in exc_same.value.errors)

    # Two domains colliding on exact same output file rejected
    collision_cfg = tmp_path / "collision.ini"
    collision_cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        "[a.example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.1\nport = 22\n"
        "target_path = /remote/a\nproxy_path = /etc/nginx/ssl/shared\n"
        "[b.example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.2\nport = 22\n"
        "target_path = /remote/b\nproxy_path = /etc/nginx/ssl/shared\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError) as exc_col:
        load_config(collision_cfg)
    assert any("destination path collision" in err for err in exc_col.value.errors)

    # Two domains sharing proxy_path directory with DISTINCT template filenames succeed
    shared_dir_ok = tmp_path / "shared_ok.ini"
    shared_dir_ok.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\n"
        "[SiteA]\ncert = a.crt\nkey = a.key\n"
        "[SiteB]\ncert = b.crt\nkey = b.key\n"
        "[a.example.com]\nserver = SiteA\nuser = u\nip = 192.0.2.1\nport = 22\n"
        "target_path = /remote/a\nproxy_path = /etc/nginx/ssl/shared\n"
        "[b.example.com]\nserver = SiteB\nuser = u\nip = 192.0.2.2\nport = 22\n"
        "target_path = /remote/b\nproxy_path = /etc/nginx/ssl/shared\n",
        encoding="utf-8",
    )
    cfg_ok = load_config(shared_dir_ok)
    assert len(cfg_ok.domains) == 2


def test_non_finite_timeouts_and_case_duplicate_domains_rejected(
    tmp_path: Path,
    ssh_files: tuple[Path, Path],
) -> None:
    key_path, known_hosts = ssh_files
    bad_cfg = tmp_path / "edge.ini"
    bad_cfg.write_text(
        f"[SSH]\nlocation = {key_path}\nknown_host = {known_hosts}\ntimeout = nan\n"
        "[Proxy]\ntest_cmd = nginx -t\ntimeout = inf\n"
        "[Certbot]\ncert = fullchain.pem\nkey = privkey.pem\n"
        "[example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.1\nport = 22\n"
        "target_path = /remote/a\nproxy_path = /etc/nginx/ssl/a\n"
        "[Example.com]\nserver = Certbot\nuser = u\nip = 192.0.2.2\nport = 22\n"
        "target_path = /remote/b\nproxy_path = /etc/nginx/ssl/b\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_cfg)
    joined = "\n".join(exc_info.value.errors)
    assert "[SSH] invalid 'timeout' value 'nan'" in joined
    assert "[Proxy] invalid 'timeout' value 'inf'" in joined
    assert "[Example.com] duplicate domain section" in joined
