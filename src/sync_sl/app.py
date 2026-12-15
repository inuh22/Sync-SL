import os
import subprocess
from pathlib import Path

from sync_sl.deployer import deploy_pair, staging_directory
from sync_sl.ini_parser import ALLOWED_SERVERS, DEFAULT_CONFIG_PATH, load_config
from sync_sl.ssh_client import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_SFTP_TIMEOUT,
    RemoteSession,
    SSHTransferError,
)


def _resolve_timeouts(ssh_section) -> tuple[float, float]:
    """Parse optional [SSH] timeout override, returning (connect_timeout, sftp_timeout)."""
    raw_timeout = ssh_section.get("timeout", "").strip()
    if not raw_timeout:
        return DEFAULT_CONNECT_TIMEOUT, DEFAULT_SFTP_TIMEOUT

    try:
        parsed = float(raw_timeout)
    except ValueError as exc:
        raise SystemExit(
            f"[X] Invalid [SSH] timeout value: '{raw_timeout}' (must be a positive number)"
        ) from exc

    if parsed <= 0:
        raise SystemExit(
            f"[X] Invalid [SSH] timeout value: '{raw_timeout}' (must be > 0)"
        )
    return parsed, parsed


def main(config_path: str = DEFAULT_CONFIG_PATH) -> None:
    """Run SSL/TLS certificate synchronization for all configured domains."""
    print("Effective UID:", os.geteuid())
    config, domains = load_config(config_path)

    ssh_section = config["SSH"]
    ssh_key = ssh_section["location"]
    known_hosts = ssh_section["known_host"]
    connect_timeout, sftp_timeout = _resolve_timeouts(ssh_section)

    for domain, domain_cfg in domains.items():
        server_type = domain_cfg["server"]
        if server_type not in ALLOWED_SERVERS or server_type not in config:
            print(
                f"[X] Invalid Server Type Skipping: {domain} > server: {server_type}"
            )
            continue

        cert_name = config[server_type]["cert"]
        key_name = config[server_type]["key"]
        target_dir = domain_cfg["target_path"]
        proxy_path = Path(domain_cfg["proxy_path"])

        try:
            port = int(domain_cfg["port"])
        except ValueError as error:
            print(f"[X] Invalid port for {domain}: {error}")
            continue

        try:
            with RemoteSession(
                hostname=domain_cfg["ip"],
                port=port,
                username=domain_cfg["user"],
                key_filename=ssh_key,
                known_hosts=known_hosts,
                connect_timeout=connect_timeout,
                sftp_timeout=sftp_timeout,
            ) as session:
                print(f"-----------------------------\n[/] Connected to {domain}")

                with staging_directory() as stage_dir:
                    staged_cert, staged_key = session.fetch_cert_and_key(
                        remote_dir=target_dir,
                        cert_name=cert_name,
                        key_name=key_name,
                        stage_dir=stage_dir,
                    )

                    result = subprocess.run(
                        [
                            "openssl",
                            "x509",
                            "-in",
                            cert_name,
                            "-noout",
                            "-checkhost",
                            domain,
                        ],
                        cwd=stage_dir,
                        capture_output=True,
                        text=True,
                    )
                    if result.returncode != 0:
                        print(f"[X] Certificate validation failed: {domain}")
                        continue
                    dom_check = result.stdout.strip()
                    if dom_check == f"Hostname {domain} does NOT match certificate":
                        print(f"[X] Skipping {dom_check}")
                        continue

                    try:
                        deploy_pair(
                            staged_cert=staged_cert,
                            staged_key=staged_key,
                            proxy_path=proxy_path,
                            cert_name=cert_name,
                            key_name=key_name,
                        )
                        print(
                            f"[+] Deployed {cert_name} and {key_name} to {proxy_path}"
                        )
                    except OSError as error:
                        print(f"[X] Deployment failed for {domain}: {error}")

        except SSHTransferError as error:
            print(f"[X] Transfer failed for {domain}: {error}")


if __name__ == "__main__":
    main()
