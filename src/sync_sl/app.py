"""CLI entry point and orchestration for Sync_SL."""

import argparse
import os
from pathlib import Path

from rich.console import Console

from sync_sl import __version__
from sync_sl.deployer import deploy_pair, staging_directory
from sync_sl.ini_parser import DEFAULT_CONFIG_PATH, ConfigError, load_config
from sync_sl.models import DomainConfig, SyncResult, SyncStatus
from sync_sl.ssh_client import RemoteSession, SSHTransferError
from sync_sl.ui import (
    build_console,
    configure_logging,
    domain_spinner,
    render_summary_table,
)
from sync_sl.validation import CertificateValidationError, validate_cert_and_key

EXIT_OK = 0
EXIT_DOMAIN_FAILURE = 1
EXIT_CONFIG_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for sync-sl."""
    parser = argparse.ArgumentParser(
        prog="sync-sl",
        description=(
            "Centralized SSL/TLS certificate synchronization over SSH/SFTP "
            "with pure-Python certificate validation and atomic deployment."
        ),
        epilog=(
            "Examples:\n"
            "  sudo sync-sl\n"
            "  sudo sync-sl --dry-run --verbose\n"
            "  sudo sync-sl --domain example.com --domain api.example.com\n"
            "  sudo sync-sl --quiet --log-file /var/log/sync-sl.log"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-c",
        "--config",
        default=DEFAULT_CONFIG_PATH,
        metavar="PATH",
        help=f"Path to INI configuration file (default: {DEFAULT_CONFIG_PATH}).",
    )
    parser.add_argument(
        "-d",
        "--domain",
        action="append",
        dest="domains",
        metavar="NAME",
        help="Sync only the specified domain (repeatable).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Connect, fetch, validate, and diff without writing files or changing permissions.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Override anti-downgrade protection when replacing with an earlier-expiring cert.",
    )

    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose DEBUG logging.",
    )
    verbosity.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress spinner, info logs, and summary table; show warnings and errors only.",
    )

    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output (also honored via NO_COLOR env var).",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        metavar="PATH",
        help="Write plain-text timestamped logs to PATH (always records INFO/DEBUG).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _select_domains(
    configured_domains: list[DomainConfig],
    requested: list[str] | None,
) -> tuple[list[DomainConfig], list[str]]:
    """Filter configured domains by --domain flags, returning (selected, unknown)."""
    if not requested:
        return configured_domains, []

    by_name = {d.domain: d for d in configured_domains}
    seen: set[str] = set()
    selected: list[DomainConfig] = []
    unknown: list[str] = []

    for name in requested:
        if name in seen:
            continue
        seen.add(name)
        match = by_name.get(name)
        if match is None:
            unknown.append(name)
        else:
            selected.append(match)

    return selected, unknown


def run_sync(
    args: argparse.Namespace,
    *,
    console: Console | None = None,
) -> int:
    """Execute certificate synchronization using parsed CLI arguments."""
    active_console = console or build_console(no_color=args.no_color)

    try:
        logger, file_handler = configure_logging(
            console=active_console,
            verbose=args.verbose,
            quiet=args.quiet,
            log_file=args.log_file,
        )
    except OSError as exc:
        active_console.print(
            f"[X] Cannot open log file '{args.log_file}': {exc}",
            style="bold red",
        )
        return EXIT_CONFIG_ERROR

    try:
        logger.debug("Effective UID: %s", os.geteuid())
        logger.debug("Loading configuration from %s", args.config)

        try:
            app_config = load_config(args.config)
        except ConfigError as error:
            for line in str(error).splitlines():
                logger.error("%s", line)
            return EXIT_CONFIG_ERROR

        for warning in app_config.warnings:
            logger.warning("%s", warning)

        target_domains, unknown_domains = _select_domains(
            app_config.domains, args.domains
        )
        if unknown_domains:
            available = ", ".join(d.domain for d in app_config.domains) or "none"
            missing = ", ".join(unknown_domains)
            logger.error(
                "Unknown --domain value(s): %s (available in config: %s)",
                missing,
                available,
            )
            return EXIT_CONFIG_ERROR

        if args.dry_run:
            logger.info("Running in dry-run mode; no files will be modified.")

        ssh = app_config.ssh
        results: list[SyncResult] = []
        show_spinner = not args.quiet and not args.verbose

        for domain_cfg in target_domains:
            domain = domain_cfg.domain
            cert_name = domain_cfg.template.cert
            key_name = domain_cfg.template.key

            try:
                with domain_spinner(
                    active_console,
                    f"Syncing {domain} ({domain_cfg.server})...",
                    enabled=show_spinner,
                ):
                    logger.debug(
                        "Connecting to %s (%s:%d as %s)",
                        domain,
                        domain_cfg.host,
                        domain_cfg.port,
                        domain_cfg.user,
                    )
                    with RemoteSession(
                        hostname=domain_cfg.host,
                        port=domain_cfg.port,
                        username=domain_cfg.user,
                        key_filename=str(ssh.key_path),
                        known_hosts=str(ssh.known_hosts_path),
                        connect_timeout=ssh.connect_timeout,
                        sftp_timeout=ssh.sftp_timeout,
                    ) as session:
                        logger.debug("Connected to %s; staging files", domain)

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
                                    force=args.force,
                                )
                            except CertificateValidationError as error:
                                logger.error("Validation failed for %s: %s", domain, error)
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
                                logger.warning("%s", warning)

                            logger.debug(
                                "Validated %s (chain=%d, expires in %d days)",
                                domain,
                                report.chain_length,
                                report.expires_in_days,
                            )

                            try:
                                outcome = deploy_pair(
                                    staged_cert=staged_cert,
                                    staged_key=staged_key,
                                    proxy_path=domain_cfg.proxy_path,
                                    cert_name=cert_name,
                                    key_name=key_name,
                                    dry_run=args.dry_run,
                                )
                            except OSError as error:
                                logger.error("Deployment failed for %s: %s", domain, error)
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
                                msg = (
                                    "Would deploy (dry-run)"
                                    if args.dry_run
                                    else f"Deployed to {domain_cfg.proxy_path}"
                                )
                                logger.info(
                                    "%s: %s (expires in %dd)",
                                    domain,
                                    msg,
                                    report.expires_in_days,
                                )
                                results.append(
                                    SyncResult(
                                        domain=domain,
                                        server=domain_cfg.server,
                                        status=SyncStatus.UPDATED,
                                        expires_in_days=report.expires_in_days,
                                        message=msg,
                                    )
                                )
                            elif outcome.permissions_repaired:
                                msg = (
                                    "Would repair permissions (dry-run)"
                                    if args.dry_run
                                    else "Unchanged (permissions repaired)"
                                )
                                logger.info(
                                    "%s: %s (expires in %dd)",
                                    domain,
                                    msg,
                                    report.expires_in_days,
                                )
                                results.append(
                                    SyncResult(
                                        domain=domain,
                                        server=domain_cfg.server,
                                        status=SyncStatus.UNCHANGED,
                                        expires_in_days=report.expires_in_days,
                                        message=msg,
                                    )
                                )
                            else:
                                logger.info(
                                    "%s: Unchanged — skipped write (expires in %dd)",
                                    domain,
                                    report.expires_in_days,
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
                logger.error("Transfer failed for %s: %s", domain, error)
                results.append(
                    SyncResult(
                        domain=domain,
                        server=domain_cfg.server,
                        status=SyncStatus.FAILED,
                        message=str(error),
                    )
                )

        if not args.quiet:
            render_summary_table(active_console, results, dry_run=args.dry_run)

        has_failures = any(r.status is SyncStatus.FAILED for r in results)
        return EXIT_DOMAIN_FAILURE if has_failures else EXIT_OK
    finally:
        if file_handler is not None:
            logger.removeHandler(file_handler)
            file_handler.close()


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning semantic exit code (0=ok, 1=domain failure, 2=config/CLI error)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return run_sync(args)


if __name__ == "__main__":
    raise SystemExit(main())
