"""Terminal UX, Rich logging, spinners, and summary table rendering for Sync_SL."""

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext, suppress
from pathlib import Path

from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table
from rich.text import Text

from sync_sl.models import SyncResult, SyncStatus
from sync_sl.validation import DEFAULT_EXPIRY_WARN_DAYS

LOGGER_NAME = "sync_sl"


def build_console(*, no_color: bool = False, stderr: bool = False) -> Console:
    """Create a Rich Console respecting --no-color, NO_COLOR, and TTY auto-detection."""
    disable_color = no_color or bool(os.environ.get("NO_COLOR"))
    return Console(no_color=disable_color, stderr=stderr)


def configure_logging(
    *,
    console: Console,
    verbose: bool = False,
    quiet: bool = False,
    log_file: Path | None = None,
) -> tuple[logging.Logger, logging.FileHandler | None]:
    """Configure structured logging for console (Rich) and optional plain-text log file.

    - Console handler level: DEBUG (--verbose), WARNING (--quiet), INFO (default).
    - File handler level: DEBUG (--verbose) or INFO (default and --quiet), always plain text.
    """
    logger = logging.getLogger(LOGGER_NAME)
    for existing in list(logger.handlers):
        logger.removeHandler(existing)
        with suppress(Exception):
            existing.close()

    logger.propagate = False
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    console_level = (
        logging.DEBUG if verbose else (logging.WARNING if quiet else logging.INFO)
    )
    rich_handler = RichHandler(
        console=console,
        show_path=False,
        show_time=verbose,
        rich_tracebacks=verbose,
        markup=False,
    )
    rich_handler.setLevel(console_level)
    logger.addHandler(rich_handler)

    # Keep third-party Paramiko logs quiet unless --verbose is requested
    logging.getLogger("paramiko").setLevel(
        logging.INFO if verbose else logging.WARNING
    )

    file_handler: logging.FileHandler | None = None
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        logger.addHandler(file_handler)

    return logger, file_handler


def log_file_only(
    logger: logging.Logger,
    file_handler: logging.FileHandler | None,
    message: str,
    *,
    level: int = logging.INFO,
) -> None:
    """Write a log entry directly to the file handler without duplicating console output."""
    if file_handler is None:
        return
    record = logger.makeRecord(
        logger.name,
        level,
        __file__,
        0,
        message,
        (),
        None,
    )
    file_handler.handle(record)


@contextmanager
def domain_spinner(
    console: Console,
    message: str,
    *,
    enabled: bool,
) -> Iterator[None]:
    """Display a live Rich spinner only in interactive TTY sessions when enabled."""
    if enabled and console.is_terminal:
        with console.status(message, spinner="dots"):
            yield
    else:
        with nullcontext():
            yield


def _format_status(status: SyncStatus, *, dry_run: bool) -> Text:
    if status is SyncStatus.UPDATED:
        label = "✔ Would update" if dry_run else "✔ Updated"
        return Text(label, style="bold green")
    if status is SyncStatus.UNCHANGED:
        return Text("• Unchanged", style="cyan")
    if status is SyncStatus.SKIPPED:
        return Text("• Skipped", style="yellow")
    return Text("✖ Failed", style="bold red")


def _format_expiry(
    days: int | None,
    *,
    warn_days: int = DEFAULT_EXPIRY_WARN_DAYS,
) -> Text:
    if days is None:
        return Text("—", style="dim")
    label = f"{days} day" if days == 1 else f"{days} days"
    if days < warn_days:
        return Text(label, style="bold yellow")
    return Text(label)


def render_summary_table(
    console: Console,
    results: list[SyncResult],
    *,
    dry_run: bool = False,
    warn_days: int = DEFAULT_EXPIRY_WARN_DAYS,
) -> None:
    """Render an end-of-run summary table and totals line."""
    title = "Sync_SL Summary (Dry Run)" if dry_run else "Sync_SL Summary"
    table = Table(title=title, show_lines=False)
    table.add_column("Domain", style="bold", no_wrap=True)
    table.add_column("Server", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Expires In", justify="right", no_wrap=True)
    table.add_column("Notes")

    for result in results:
        table.add_row(
            result.domain,
            result.server,
            _format_status(result.status, dry_run=dry_run),
            _format_expiry(result.expires_in_days, warn_days=warn_days),
            result.message,
        )

    console.print()
    console.print(table)

    updated = sum(r.status is SyncStatus.UPDATED for r in results)
    unchanged = sum(r.status is SyncStatus.UNCHANGED for r in results)
    skipped = sum(r.status is SyncStatus.SKIPPED for r in results)
    failed = sum(r.status is SyncStatus.FAILED for r in results)

    updated_label = "would update" if dry_run else "updated"
    summary_parts = [
        f"{updated} {updated_label}",
        f"{unchanged} unchanged",
    ]
    if skipped:
        summary_parts.append(f"{skipped} skipped")
    summary_parts.append(f"{failed} failed")

    summary_style = "bold red" if failed else "bold green"
    console.print(Text(f"Summary: {', '.join(summary_parts)}", style=summary_style))
