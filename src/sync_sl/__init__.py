"""Sync_SL: Centralized SSL/TLS certificate synchronization."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("sync-sl")
except PackageNotFoundError:
    __version__ = "0.0.0+dev"
