import os

from sync_sl.deployer import deploy_pair, staging_directory
from sync_sl.ini_parser import DEFAULT_CONFIG_PATH, ConfigError, load_config
from sync_sl.models import SyncResult, SyncStatus
from sync_sl.ssh_client import RemoteSession, SSHTransferError
from sync_sl.validation import CertificateValidationError, validate_cert_and_key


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
    results: list[SyncResult] = []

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

                    try:
                        report = validate_cert_and_key(
                            cert_path=staged_cert,
                            key_path=staged_key,
                            domain=domain,
                            existing_cert_path=domain_cfg.proxy_path / cert_name,
                        )
                    except CertificateValidationError as error:
                        print(f"[X] Validation failed for {domain}: {error}")
                        results.append(
                            SyncResult(
                                domain=domain,
                                server=domain_cfg.server,
                                status=SyncStatus.FAILED,
                                message=str(error),
                            )
                        )
                        continue

                    for warning in report.warnings:
                        print(f"[!] Warning: {warning}")

                    try:
                        outcome = deploy_pair(
                            staged_cert=staged_cert,
                            staged_key=staged_key,
                            proxy_path=domain_cfg.proxy_path,
                            cert_name=cert_name,
                            key_name=key_name,
                        )
                    except OSError as error:
                        print(f"[X] Deployment failed for {domain}: {error}")
                        results.append(
                            SyncResult(
                                domain=domain,
                                server=domain_cfg.server,
                                status=SyncStatus.FAILED,
                                expires_in_days=report.expires_in_days,
                                message=str(error),
                            )
                        )
                        continue

                    if outcome.changed:
                        print(
                            f"[+] Deployed {cert_name} and {key_name} to "
                            f"{domain_cfg.proxy_path} (expires in {report.expires_in_days}d)"
                        )
                        results.append(
                            SyncResult(
                                domain=domain,
                                server=domain_cfg.server,
                                status=SyncStatus.UPDATED,
                                expires_in_days=report.expires_in_days,
                                message="Deployed",
                            )
                        )
                    elif outcome.permissions_repaired:
                        print(
                            f"[~] Unchanged content for {domain}; repaired permissions "
                            f"(0644/0600) (expires in {report.expires_in_days}d)"
                        )
                        results.append(
                            SyncResult(
                                domain=domain,
                                server=domain_cfg.server,
                                status=SyncStatus.UNCHANGED,
                                expires_in_days=report.expires_in_days,
                                message="Unchanged (permissions repaired)",
                            )
                        )
                    else:
                        print(
                            f"[=] Unchanged {domain} — skipped write "
                            f"(expires in {report.expires_in_days}d)"
                        )
                        results.append(
                            SyncResult(
                                domain=domain,
                                server=domain_cfg.server,
                                status=SyncStatus.UNCHANGED,
                                expires_in_days=report.expires_in_days,
                                message="Unchanged",
                            )
                        )

        except SSHTransferError as error:
            print(f"[X] Transfer failed for {domain}: {error}")
            results.append(
                SyncResult(
                    domain=domain,
                    server=domain_cfg.server,
                    status=SyncStatus.FAILED,
                    message=str(error),
                )
            )

    updated = sum(r.status is SyncStatus.UPDATED for r in results)
    unchanged = sum(r.status is SyncStatus.UNCHANGED for r in results)
    failed = sum(r.status is SyncStatus.FAILED for r in results)
    print(
        f"-----------------------------\n"
        f"Summary: {updated} updated, {unchanged} unchanged, {failed} failed"
    )


if __name__ == "__main__":
    main()
