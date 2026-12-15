"""CLI entry point and orchestration for Sync_SL."""

import argparse
import os
from pathlib import Path

from rich.console import Console
from rich.text import Text

from sync_sl import __version__
from sync_sl.deployer import (
    DeploymentBackup,
    ProxyCommandError,
    deploy_pair,
    staging_directory,
    test_and_reload_proxy,
)
from sync_sl.ini_parser import DEFAULT_CONFIG_PATH, ConfigError, load_config
from sync_sl.models import DomainConfig, SyncResult, SyncStatus
from sync_sl.ssh_client import RemoteFileError, RemoteSession, SSHTransferError
from sync_sl.ui import (
    build_console,
    configure_logging,
    domain_spinner,
    log_file_only,
    render_summary_table,
)
from sync_sl.validation import (
    DEFAULT_EXPIRY_WARN_DAYS,
    CertificateValidationError,
    validate_cert_and_key,
)

EXIT_OK = 0
EXIT_DOMAIN_FAILURE = 1
EXIT_CONFIG_ERROR = 2
EXIT_INTERRUPTED = 130


def _non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid non-negative integer value: '{value}'"
        ) from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError(
            f"value must be >= 0 (got {parsed})"
        )
    return parsed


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
            "  sudo sync-sl -t\n"
            "  sudo sync-sl\n"
            "  sudo sync-sl --dry-run --verbose\n"
            "  sudo sync-sl --domain example.com --domain api.example.com\n"
            "  sudo sync-sl --quiet --log /var/log/sync-sl.log"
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
        "-t",
        "--test-config",
        action="store_true",
        help="Validate configuration and exit without connecting to remote servers.",
    )
    parser.add_argument(
        "-d",
        "--domain",
        action="append",
        dest="domains",
        metavar="NAME",
        help="Sync only the specified domain (repeatable, case-insensitive).",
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
    parser.add_argument(
        "--no-reload",
        action="store_true",
        help="Skip configured [Proxy] test_cmd and reload_cmd even if certificates changed.",
    )
    parser.add_argument(
        "--warn-days",
        type=_non_negative_int,
        default=DEFAULT_EXPIRY_WARN_DAYS,
        metavar="DAYS",
        help=(
            f"Warn when a valid certificate has fewer than DAYS remaining "
            f"(default: {DEFAULT_EXPIRY_WARN_DAYS})."
        ),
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
        "--log",
        dest="log_file",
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
    """Filter configured domains by --domain flags (case-insensitive)."""
    if not requested:
        return configured_domains, []

    by_name = {d.domain.lower(): d for d in configured_domains}
    seen: set[str] = set()
    selected: list[DomainConfig] = []
    unknown: list[str] = []

    for name in requested:
        key = name.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        match = by_name.get(key)
        if match is None:
            unknown.append(name)
        else:
            selected.append(match)

    return selected, unknown


def _group_domains_by_endpoint(
    domains: list[DomainConfig],
) -> list[tuple[tuple[str, int, str], list[DomainConfig]]]:
    """Group domains sharing the same (host, port, user) while preserving config order."""
    grouped: dict[tuple[str, int, str], list[DomainConfig]] = {}
    for domain_cfg in domains:
        endpoint = (domain_cfg.host, domain_cfg.port, domain_cfg.user)
        grouped.setdefault(endpoint, []).append(domain_cfg)
    return list(grouped.items())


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
        err_console = build_console(no_color=args.no_color, stderr=True)
        err_console.print(
            f"[X] Cannot open log file '{args.log_file}': {exc}",
            style="bold red",
            markup=False,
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

        if args.test_config:
            domain_count = len(target_domains)
            template_count = len(app_config.templates)
            domain_word = "domain" if domain_count == 1 else "domains"
            template_word = "template" if template_count == 1 else "templates"
            proxy_note = ", proxy configured" if app_config.proxy is not None else ""
            ok_msg = (
                f"Configuration OK: {args.config} "
                f"({domain_count} {domain_word}, {template_count} {template_word}{proxy_note})"
            )
            log_file_only(logger, file_handler, ok_msg)
            if not args.quiet:
                active_console.print(Text(f"✔ {ok_msg}", style="bold green"))
            return EXIT_OK

        if args.dry_run:
            logger.info("Running in dry-run mode; no files will be modified.")

        ssh = app_config.ssh
        results: list[SyncResult] = []
        deployed_backups: list[tuple[str, DeploymentBackup]] = []
        show_spinner = not args.quiet and not args.verbose

        for (host, port, user), host_domains in _group_domains_by_endpoint(target_domains):
            logger.debug(
                "Opening SSH session to %s:%d as %s (%d domain(s))",
                host,
                port,
                user,
                len(host_domains),
            )
            processed_domains: set[str] = set()
            try:
                with domain_spinner(
                    active_console,
                    f"Connecting to {host}:{port}...",
                    enabled=show_spinner,
                ):
                    session = RemoteSession(
                        hostname=host,
                        port=port,
                        username=user,
                        key_filename=str(ssh.key_path),
                        known_hosts=str(ssh.known_hosts_path),
                        connect_timeout=ssh.connect_timeout,
                        sftp_timeout=ssh.sftp_timeout,
                    )
                    session.__enter__()

                try:
                    logger.debug(
                        "Connected to %s:%d; syncing %d domain(s)",
                        host,
                        port,
                        len(host_domains),
                    )
                    for domain_cfg in host_domains:
                        domain = domain_cfg.domain
                        cert_name = domain_cfg.template.cert
                        key_name = domain_cfg.template.key
                        processed_domains.add(domain)

                        with domain_spinner(
                            active_console,
                            f"Syncing {domain} ({domain_cfg.server})...",
                            enabled=show_spinner,
                        ):
                            with staging_directory() as stage_dir:
                                try:
                                    staged_cert, staged_key = session.fetch_cert_and_key(
                                        remote_dir=domain_cfg.target_path,
                                        cert_name=cert_name,
                                        key_name=key_name,
                                        stage_dir=stage_dir,
                                    )
                                except RemoteFileError as error:
                                    logger.error(
                                        "Transfer failed for %s: %s", domain, error
                                    )
                                    results.append(
                                        SyncResult(
                                            domain=domain,
                                            server=domain_cfg.server,
                                            status=SyncStatus.FAILED,
                                            message=str(error),
                                        )
                                    )
                                    continue

                                try:
                                    report = validate_cert_and_key(
                                        cert_path=staged_cert,
                                        key_path=staged_key,
                                        domain=domain,
                                        existing_cert_path=domain_cfg.proxy_path / cert_name,
                                        warn_days=args.warn_days,
                                        force=args.force,
                                    )
                                except CertificateValidationError as error:
                                    logger.error(
                                        "Validation failed for %s: %s", domain, error
                                    )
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
                                    logger.error(
                                        "Deployment failed for %s: %s", domain, error
                                    )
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
                                    if outcome.backup is not None:
                                        deployed_backups.append((domain, outcome.backup))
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
                finally:
                    session.__exit__(None, None, None)

            except SSHTransferError as error:
                for domain_cfg in host_domains:
                    if domain_cfg.domain in processed_domains and any(
                        r.domain == domain_cfg.domain for r in results
                    ):
                        continue
                    logger.error(
                        "Transfer failed for %s: %s", domain_cfg.domain, error
                    )
                    results.append(
                        SyncResult(
                            domain=domain_cfg.domain,
                            server=domain_cfg.server,
                            status=SyncStatus.FAILED,
                            message=str(error),
                        )
                    )

        proxy_failed = False
        if app_config.proxy is not None:
            if args.dry_run:
                if any(r.status is SyncStatus.UPDATED for r in results):
                    if args.no_reload:
                        logger.info("Dry-run: skipping [Proxy] test/reload (--no-reload).")
                    else:
                        logger.info("Dry-run: would run configured [Proxy] test/reload.")
            elif not deployed_backups:
                logger.debug("No certificates changed; skipping [Proxy] test/reload.")
            elif args.no_reload:
                logger.info("Skipping [Proxy] test/reload (--no-reload).")
            else:
                try:
                    with domain_spinner(
                        active_console,
                        "Testing and reloading reverse proxy...",
                        enabled=show_spinner,
                    ):
                        proxy_res = test_and_reload_proxy(
                            app_config.proxy,
                            deployed_backups,
                        )
                    if proxy_res.tested and proxy_res.reloaded:
                        logger.info("Reverse proxy configuration test passed and proxy reloaded.")
                    elif proxy_res.tested:
                        logger.info("Reverse proxy configuration test passed.")
                    elif proxy_res.reloaded:
                        logger.info("Reverse proxy reloaded.")
                except ProxyCommandError as error:
                    proxy_failed = True
                    logger.error("%s", error)
                    if error.output:
                        for line in error.output.splitlines():
                            logger.error("  %s", line)

                    if error.stage == "test":
                        rolled_back_domains = {d for d, _ in deployed_backups}
                        if error.rollback_errors:
                            for rb_err in error.rollback_errors:
                                logger.error("Rollback failed for %s", rb_err)
                        else:
                            logger.warning(
                                "Rolled back %d modified domain(s) after proxy test failure.",
                                len(rolled_back_domains),
                            )
                        results = [
                            SyncResult(
                                domain=r.domain,
                                server=r.server,
                                status=SyncStatus.FAILED,
                                expires_in_days=r.expires_in_days,
                                message="Rolled back: proxy test failed",
                            )
                            if r.domain in rolled_back_domains
                            else r
                            for r in results
                        ]
                    else:
                        logger.warning(
                            "Proxy reload failed; verified certificates remain deployed on disk."
                        )

        if not args.quiet and results:
            render_summary_table(
                active_console,
                results,
                dry_run=args.dry_run,
                warn_days=args.warn_days,
            )

        has_failures = proxy_failed or any(
            r.status is SyncStatus.FAILED for r in results
        )
        return EXIT_DOMAIN_FAILURE if has_failures else EXIT_OK
    finally:
        if file_handler is not None:
            logger.removeHandler(file_handler)
            file_handler.close()


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning semantic exit code (0=ok, 1=domain failure, 2=config/CLI error, 130=Ctrl+C)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_sync(args)
    except KeyboardInterrupt:
        err_console = build_console(no_color=args.no_color, stderr=True)
        err_console.print("Aborted by user.", style="bold yellow", markup=False)
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    raise SystemExit(main())
