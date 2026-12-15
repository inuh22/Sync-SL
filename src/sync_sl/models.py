"""Typed data models for Sync_SL configuration and synchronization results."""

from dataclasses import dataclass
from enum import Enum
from pathlib import Path

DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_SFTP_TIMEOUT = 15.0
DEFAULT_PROXY_TIMEOUT = 30.0


@dataclass(frozen=True)
class SSHConfig:
    """SSH authentication, host verification, and timeout configuration."""

    key_path: Path
    known_hosts_path: Path
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    sftp_timeout: float = DEFAULT_SFTP_TIMEOUT


@dataclass(frozen=True)
class ServerTemplate:
    """Remote certificate and private key filename template for a server type."""

    name: str
    cert: str
    key: str


@dataclass(frozen=True)
class DomainConfig:
    """Validated synchronization settings for a single domain."""

    domain: str
    server: str
    template: ServerTemplate
    user: str
    host: str
    port: int
    target_path: str
    proxy_path: Path


@dataclass(frozen=True)
class ProxyConfig:
    """Optional reverse proxy test and reload commands."""

    test_cmd: str | None = None
    reload_cmd: str | None = None
    timeout: float = DEFAULT_PROXY_TIMEOUT


@dataclass(frozen=True)
class AppConfig:
    """Complete validated Sync_SL application configuration."""

    ssh: SSHConfig
    templates: dict[str, ServerTemplate]
    domains: list[DomainConfig]
    proxy: ProxyConfig | None = None
    warnings: tuple[str, ...] = ()


class SyncStatus(Enum):
    """Outcome status for a single domain synchronization."""

    UPDATED = "updated"
    UNCHANGED = "unchanged"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class SyncResult:
    """Result record for a single domain synchronization."""

    domain: str
    server: str
    status: SyncStatus
    expires_in_days: int | None = None
    message: str = ""
