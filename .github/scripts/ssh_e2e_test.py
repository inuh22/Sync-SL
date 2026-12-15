"""Real OpenSSH + SFTP + X.509 + Proxy rollback end-to-end test for CI."""

import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_port(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"sshd did not start listening on {host}:{port} within {timeout}s")


def find_sftp_server() -> str:
    candidates = [
        "/usr/lib/openssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
        "/usr/libexec/sftp-server",
        "internal-sftp",
    ]
    for candidate in candidates:
        if candidate == "internal-sftp" or os.path.exists(candidate):
            return candidate
    return "internal-sftp"


def make_cert_pair(domain: str, days_after: int) -> tuple[bytes, bytes]:
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CI Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subj)
        .issuer_name(ca_subj)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
        .issuer_name(ca_subj)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days_after))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(domain)]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(
        serialization.Encoding.PEM
    )
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def run_sync_sl(sync_bin: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "COLUMNS": "140"}
    return subprocess.run(
        [sync_bin, *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def main() -> int:
    sync_bin = shutil.which("sync-sl")
    if not sync_bin:
        raise RuntimeError("sync-sl binary not found on PATH")
    sshd_bin = shutil.which("sshd") or "/usr/sbin/sshd"
    if not os.path.exists(sshd_bin):
        raise RuntimeError("sshd binary not found")

    port = find_free_port()
    current_user = os.environ.get("USER") or "runner"

    with tempfile.TemporaryDirectory(prefix="sync-sl-ci-e2e-") as tmpdir:
        root = Path(tmpdir)
        os.chmod(root, 0o755)

        # 1. Generate SSH host key & client key
        host_key = root / "ssh_host_ed25519_key"
        client_key = root / "client_ed25519"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)],
            check=True,
        )
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(client_key)],
            check=True,
        )
        os.chmod(client_key, 0o600)

        auth_keys = root / "authorized_keys"
        auth_keys.write_text(
            (root / "client_ed25519.pub").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        os.chmod(auth_keys, 0o600)

        sshd_cfg = root / "sshd_config"
        sshd_cfg.write_text(
            f"Port {port}\n"
            "ListenAddress 127.0.0.1\n"
            f"HostKey {host_key}\n"
            f"AuthorizedKeysFile {auth_keys}\n"
            "PasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\n"
            "PubkeyAuthentication yes\n"
            "StrictModes no\n"
            "UsePAM no\n"
            f"PidFile {root / 'sshd.pid'}\n"
            f"Subsystem sftp {find_sftp_server()}\n",
            encoding="utf-8",
        )

        sshd_proc = subprocess.Popen(
            [sshd_bin, "-D", "-e", "-f", str(sshd_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_port("127.0.0.1", port)

            # Populate known_hosts via ssh-keyscan
            scan = subprocess.run(
                ["ssh-keyscan", "-p", str(port), "-t", "ed25519", "127.0.0.1"],
                capture_output=True,
                text=True,
                check=True,
            )
            known_hosts = root / "known_hosts"
            known_hosts.write_text(scan.stdout, encoding="utf-8")
            os.chmod(known_hosts, 0o644)

            # 2. Set up Let's Encrypt-style archive + live symlinks
            domain = "ci.example.com"
            archive_dir = root / "remote" / "archive" / domain
            live_dir = root / "remote" / "live" / domain
            archive_dir.mkdir(parents=True)
            live_dir.mkdir(parents=True)

            cert_80, key_80 = make_cert_pair(domain, days_after=80)
            cert_60, key_60 = make_cert_pair(domain, days_after=60)
            cert_95, key_95 = make_cert_pair(domain, days_after=95)

            (archive_dir / "fullchain1.pem").write_bytes(cert_80)
            (archive_dir / "privkey1.pem").write_bytes(key_80)
            os.symlink("../../archive/ci.example.com/fullchain1.pem", live_dir / "fullchain.pem")
            os.symlink("../../archive/ci.example.com/privkey1.pem", live_dir / "privkey.pem")

            # 3. Set up real executable proxy test & reload scripts
            proxy_dir = root / "proxy_ssl" / domain
            test_count = root / "test_count.txt"
            reload_count = root / "reload_count.txt"
            fail_flag = root / "fail_proxy_test"

            test_script = root / "proxy_test.sh"
            test_script.write_text(
                "#!/usr/bin/env bash\n"
                f'echo x >> "{test_count}"\n'
                f'if [[ -f "{fail_flag}" ]]; then\n'
                '  echo "simulated nginx -t failure" >&2\n'
                "  exit 1\n"
                "fi\n"
                'echo "nginx: configuration file syntax is ok"\n',
                encoding="utf-8",
            )
            os.chmod(test_script, 0o755)

            reload_script = root / "proxy_reload.sh"
            reload_script.write_text(
                "#!/usr/bin/env bash\n"
                f'echo x >> "{reload_count}"\n',
                encoding="utf-8",
            )
            os.chmod(reload_script, 0o755)

            cfg_file = root / "config.ini"
            cfg_file.write_text(
                "[SSH]\n"
                f"location = {client_key}\n"
                f"known_host = {known_hosts}\n"
                "timeout = 10\n\n"
                "[Proxy]\n"
                f"test_cmd = {test_script}\n"
                f"reload_cmd = {reload_script}\n"
                "timeout = 10\n\n"
                "[Certbot]\n"
                "cert = fullchain.pem\n"
                "key = privkey.pem\n\n"
                f"[{domain}]\n"
                "server = Certbot\n"
                f"user = {current_user}\n"
                "ip = 127.0.0.1\n"
                f"port = {port}\n"
                f"target_path = {live_dir}\n"
                f"proxy_path = {proxy_dir}\n",
                encoding="utf-8",
            )
            os.chmod(cfg_file, 0o600)

            def lines_in(path: Path) -> int:
                return len(path.read_text().splitlines()) if path.exists() else 0

            # Scenario 1: --dry-run (exit 0, nothing written, proxy not called)
            r1 = run_sync_sl(sync_bin, "--config", str(cfg_file), "--dry-run", "--no-color")
            assert r1.returncode == 0, f"dry-run failed: {r1.stdout}\n{r1.stderr}"
            assert not proxy_dir.exists()
            assert lines_in(test_count) == 0 and lines_in(reload_count) == 0
            print("[E2E PASS 1/8] --dry-run over real SSH/SFTP")

            # Scenario 2: Fresh deploy through Let's Encrypt symlinks (exit 0, 0644/0600, proxy tested+reloaded once)
            r2 = run_sync_sl(sync_bin, "--config", str(cfg_file), "--no-color")
            assert r2.returncode == 0, f"fresh deploy failed: {r2.stdout}\n{r2.stderr}"
            assert (proxy_dir / "fullchain.pem").read_bytes() == cert_80
            assert (proxy_dir / "privkey.pem").read_bytes() == key_80
            assert stat.S_IMODE(os.lstat(proxy_dir / "fullchain.pem").st_mode) == 0o644
            assert stat.S_IMODE(os.lstat(proxy_dir / "privkey.pem").st_mode) == 0o600
            assert lines_in(test_count) == 1 and lines_in(reload_count) == 1
            ino_cert = os.lstat(proxy_dir / "fullchain.pem").st_ino
            ino_key = os.lstat(proxy_dir / "privkey.pem").st_ino
            print("[E2E PASS 2/8] Fresh deploy via SFTP symlinks + proxy test & reload")

            # Scenario 3: Idempotent second run (exit 0, inodes preserved, proxy NOT reloaded)
            r3 = run_sync_sl(sync_bin, "--config", str(cfg_file), "--no-color")
            assert r3.returncode == 0, f"idempotent run failed: {r3.stdout}\n{r3.stderr}"
            assert os.lstat(proxy_dir / "fullchain.pem").st_ino == ino_cert
            assert os.lstat(proxy_dir / "privkey.pem").st_ino == ino_key
            assert lines_in(test_count) == 1 and lines_in(reload_count) == 1
            print("[E2E PASS 3/8] Idempotent second run skipped writes and reload")

            # Scenario 4: Permission drift repaired in place without proxy reload
            os.chmod(proxy_dir / "privkey.pem", 0o644)
            r4 = run_sync_sl(sync_bin, "--config", str(cfg_file), "--no-color")
            assert r4.returncode == 0, f"perm repair failed: {r4.stdout}\n{r4.stderr}"
            assert stat.S_IMODE(os.lstat(proxy_dir / "privkey.pem").st_mode) == 0o600
            assert os.lstat(proxy_dir / "privkey.pem").st_ino == ino_key
            assert lines_in(test_count) == 1 and lines_in(reload_count) == 1
            print("[E2E PASS 4/8] Permission drift repaired in place without reload")

            # Scenario 5: Anti-downgrade blocks earlier-expiring cert (exit 1)
            (archive_dir / "fullchain1.pem").write_bytes(cert_60)
            (archive_dir / "privkey1.pem").write_bytes(key_60)
            r5 = run_sync_sl(sync_bin, "--config", str(cfg_file), "--no-color")
            assert r5.returncode == 1, f"expected anti-downgrade exit 1, got {r5.returncode}"
            assert (proxy_dir / "fullchain.pem").read_bytes() == cert_80
            assert lines_in(test_count) == 1 and lines_in(reload_count) == 1
            print("[E2E PASS 5/8] Anti-downgrade blocked earlier-expiring cert")

            # Scenario 6: --force overrides anti-downgrade (exit 0, deploys cert_60, reloads proxy)
            r6 = run_sync_sl(sync_bin, "--config", str(cfg_file), "--force", "--no-color")
            assert r6.returncode == 0, f"--force failed: {r6.stdout}\n{r6.stderr}"
            assert (proxy_dir / "fullchain.pem").read_bytes() == cert_60
            assert lines_in(test_count) == 2 and lines_in(reload_count) == 2
            print("[E2E PASS 6/8] --force override deployed & reloaded")

            # Scenario 7: Proxy test_cmd failure rolls back disk files to cert_60 and aborts reload
            (archive_dir / "fullchain1.pem").write_bytes(cert_95)
            (archive_dir / "privkey1.pem").write_bytes(key_95)
            fail_flag.write_text("1", encoding="utf-8")
            r7 = run_sync_sl(sync_bin, "--config", str(cfg_file), "--no-color")
            assert r7.returncode == 1, f"expected proxy-test-fail exit 1, got {r7.returncode}"
            assert (proxy_dir / "fullchain.pem").read_bytes() == cert_60, "cert was not rolled back!"
            assert (proxy_dir / "privkey.pem").read_bytes() == key_60, "key was not rolled back!"
            assert "Rolled back: proxy test failed" in r7.stdout, (
                f"Expected rollback note in stdout, got:\n{r7.stdout}"
            )
            assert lines_in(test_count) == 3 and lines_in(reload_count) == 2
            print("[E2E PASS 7/8] Failed proxy test_cmd rolled back files and aborted reload")

            # Scenario 8: -t (--test-config), unknown --domain (exit 2), and --quiet --log
            r8t = run_sync_sl(sync_bin, "-t", "--config", str(cfg_file), "--no-color")
            assert r8t.returncode == 0 and "Configuration OK" in r8t.stdout
            r8a = run_sync_sl(sync_bin, "--config", str(cfg_file), "--domain", "nope.example.com")
            assert r8a.returncode == 2
            fail_flag.unlink()
            (archive_dir / "fullchain1.pem").write_bytes(cert_60)
            (archive_dir / "privkey1.pem").write_bytes(key_60)
            log_file = root / "nested_logs" / "sync.log"
            r8b = run_sync_sl(
                sync_bin,
                "--config",
                str(cfg_file),
                "--quiet",
                "--log",
                str(log_file),
            )
            assert r8b.returncode == 0
            assert r8b.stdout.strip() == ""
            log_text = log_file.read_text(encoding="utf-8")
            assert "[INFO]" in log_text and domain in log_text and "\x1b[" not in log_text
            print("[E2E PASS 8/8] -t, unknown --domain (exit 2), and --quiet --log verified")
        finally:
            sshd_proc.terminate()
            try:
                sshd_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                sshd_proc.kill()

    print("All 8 real OpenSSH/SFTP E2E scenarios passed!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
