import os
import subprocess

from sync_sl.deployer import deploy_pair, staging_directory
from sync_sl.ini_parser import DEFAULT_CONFIG_PATH, ConfigError, load_config
from sync_sl.ssh_client import RemoteSession, SSHTransferError


def main(config_path: str = DEFAULT_CONFIG_PATH) -> None:
    """Run SSL/TLS certificate synchronization for all configured domains."""
    print("Effective UID:", os.geteuid())

    try:
        app_config = load_config(config_path)
    except ConfigError as error:
        print(error)
        raise SystemExit(1) from error

    for warning in app_config.warnings:
        print(f"[!] Warning: {warning}")

    ssh = app_config.ssh

    for domain_cfg in app_config.domains:
        domain = domain_cfg.domain
        cert_name = domain_cfg.template.cert
        key_name = domain_cfg.template.key

        try:
            with RemoteSession(
                hostname=domain_cfg.host,
                port=domain_cfg.port,
                username=domain_cfg.user,
                key_filename=str(ssh.key_path),
                known_hosts=str(ssh.known_hosts_path),
                connect_timeout=ssh.connect_timeout,
                sftp_timeout=ssh.sftp_timeout,
            ) as session:
                print(f"-----------------------------\n[/] Connected to {domain}")

                with staging_directory() as stage_dir:
                    staged_cert, staged_key = session.fetch_cert_and_key(
                        remote_dir=domain_cfg.target_path,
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
                            proxy_path=domain_cfg.proxy_path,
                            cert_name=cert_name,
                            key_name=key_name,
                        )
                        print(
                            f"[+] Deployed {cert_name} and {key_name} to {domain_cfg.proxy_path}"
                        )
                    except OSError as error:
                        print(f"[X] Deployment failed for {domain}: {error}")

        except SSHTransferError as error:
            print(f"[X] Transfer failed for {domain}: {error}")


if __name__ == "__main__":
    main()
