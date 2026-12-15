"""INI configuration loader and pre-flight validator for Sync_SL."""

import configparser
import ipaddress
import math
import os
import re
import shlex
import stat
from pathlib import Path, PurePosixPath

from sync_sl.models import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_PROXY_TIMEOUT,
    DEFAULT_SFTP_TIMEOUT,
    AppConfig,
    DomainConfig,
    ProxyConfig,
    ServerTemplate,
    SSHConfig,
)

DEFAULT_CONFIG_PATH = "/etc/sync-sl/config.ini"

RESERVED_SECTIONS_LOWER = frozenset({"ssh", "proxy"})
TEMPLATE_INDICATOR_KEYS = frozenset({"cert", "key", "crt", "fullchain"})
DOMAIN_INDICATOR_KEYS = frozenset({"server", "ip", "target_path", "proxy_path"})
LEGACY_TEMPLATE_KEYS = ("crt", "fullchain")
REQUIRED_DOMAIN_FIELDS = ("server", "user", "ip", "port", "target_path", "proxy_path")

_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class ConfigError(Exception):
    """Raised when one or more configuration or pre-flight validation checks fail."""

    def __init__(self, errors: list[str] | tuple[str, ...]) -> None:
        self.errors = tuple(errors)
        formatted = "\n".join(f"  - {err}" for err in self.errors)
        super().__init__(f"[X] Configuration validation failed:\n{formatted}")


def _is_valid_domain(name: str) -> bool:
    """Validate a DNS domain name or single-label wildcard (e.g. *.example.com)."""
    candidate = name.strip()
    if not candidate or len(candidate) > 253:
        return False

    if candidate.startswith("*."):
        candidate = candidate[2:]
        if not candidate or "*" in candidate:
            return False
    elif "*" in candidate:
        return False

    labels = candidate.split(".")
    if len(labels) < 2:
        return False

    return all(_DNS_LABEL_RE.match(label) is not None for label in labels)


def _is_valid_host(value: str) -> bool:
    """Validate an IPv4/IPv6 address or DNS/internal hostname."""
    candidate = value.strip()
    if not candidate or len(candidate) > 253 or any(ch.isspace() for ch in candidate):
        return False

    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass

    labels = candidate.rstrip(".").split(".")
    if not labels or any(not label for label in labels):
        return False
    return all(_DNS_LABEL_RE.match(label) is not None for label in labels)


def _is_valid_template_filename(value: str) -> bool:
    """Ensure a template cert/key value is a single safe filename without path separators."""
    candidate = value.strip()
    if not candidate or candidate in (".", ".."):
        return False
    if "/" in candidate or "\\" in candidate or "\x00" in candidate:
        return False
    return True


def _validate_absolute_path(raw: str) -> str | None:
    """Return normalized absolute POSIX path, or None if invalid/unsafe."""
    candidate = raw.strip()
    if not candidate or "\x00" in candidate or not candidate.startswith("/"):
        return None
    posix = PurePosixPath(candidate)
    if ".." in posix.parts:
        return None
    return str(posix)


def _is_template_section(section: configparser.SectionProxy) -> bool:
    """Detect server template sections by their keys without hardcoding template names."""
    keys = {k.lower() for k in section.keys()}
    has_template_keys = bool(keys & TEMPLATE_INDICATOR_KEYS)
    has_domain_keys = bool(keys & DOMAIN_INDICATOR_KEYS)
    return has_template_keys and not has_domain_keys


def _check_readable_file(
    path: Path,
    label: str,
    errors: list[str],
) -> os.stat_result | None:
    """Verify a file exists, is a regular file, and is readable without crashing on PermissionError."""
    try:
        st = path.stat()
    except PermissionError:
        errors.append(
            f"{label} cannot be accessed (permission denied): '{path}'. Try running: sudo sync-sl"
        )
        return None
    except FileNotFoundError:
        errors.append(f"{label} not found: '{path}'.")
        return None
    except OSError as exc:
        errors.append(f"{label} cannot be accessed ('{path}'): {exc}.")
        return None

    if not stat.S_ISREG(st.st_mode):
        errors.append(f"{label} is not a regular file: '{path}'.")
        return None

    if not os.access(path, os.R_OK):
        errors.append(
            f"{label} is not readable (permission denied): '{path}'. Try running: sudo sync-sl"
        )
        return None

    return st


def _find_reserved_section(
    config: configparser.ConfigParser,
    canonical_name: str,
    errors: list[str],
) -> tuple[str | None, bool]:
    """Locate a reserved section case-insensitively, flagging duplicate case variants.

    Returns (matched_section_name, had_duplicate_error).
    """
    target = canonical_name.lower()
    matches = [name for name in config.sections() if name.lower() == target]
    if len(matches) > 1:
        names_fmt = ", ".join(f"[{m}]" for m in matches)
        errors.append(
            f"Duplicate [{canonical_name}] sections found ({names_fmt}); keep only one."
        )
        return None, True
    if not matches:
        return None, False
    return matches[0], False


def _parse_ssh_section(
    config: configparser.ConfigParser,
    errors: list[str],
    warnings: list[str],
    *,
    check_ssh_files: bool,
) -> SSHConfig | None:
    section_name, duplicate_error = _find_reserved_section(config, "SSH", errors)
    if duplicate_error:
        return None
    if section_name is None:
        errors.append("Missing required [SSH] section.")
        return None

    ssh = config[section_name]
    raw_key = ssh.get("location", "").strip()
    raw_known_hosts = ssh.get("known_host", "").strip()
    raw_timeout = ssh.get("timeout", "").strip()

    section_ok = True
    if not raw_key:
        errors.append("[SSH] missing required key 'location'.")
        section_ok = False
    if not raw_known_hosts:
        errors.append("[SSH] missing required key 'known_host'.")
        section_ok = False

    connect_timeout = DEFAULT_CONNECT_TIMEOUT
    sftp_timeout = DEFAULT_SFTP_TIMEOUT
    if raw_timeout:
        try:
            parsed_timeout = float(raw_timeout)
            if not math.isfinite(parsed_timeout) or parsed_timeout <= 0:
                raise ValueError("must be finite and > 0")
            connect_timeout = parsed_timeout
            sftp_timeout = parsed_timeout
        except ValueError:
            errors.append(
                f"[SSH] invalid 'timeout' value '{raw_timeout}' (must be a finite positive number)."
            )
            section_ok = False

    if check_ssh_files:
        if raw_key:
            key_path = Path(raw_key)
            key_stat = _check_readable_file(key_path, "[SSH] private key file", errors)
            if key_stat is None:
                section_ok = False
            else:
                key_mode = stat.S_IMODE(key_stat.st_mode)
                if key_mode & 0o077:
                    warnings.append(
                        f"SSH private key '{key_path}' has permissions {oct(key_mode)}; recommended 0o600."
                    )

        if raw_known_hosts:
            known_hosts_path = Path(raw_known_hosts)
            if _check_readable_file(known_hosts_path, "[SSH] known_hosts file", errors) is None:
                section_ok = False

    if not section_ok:
        return None

    return SSHConfig(
        key_path=Path(raw_key),
        known_hosts_path=Path(raw_known_hosts),
        connect_timeout=connect_timeout,
        sftp_timeout=sftp_timeout,
    )


def _parse_proxy_section(
    config: configparser.ConfigParser,
    errors: list[str],
) -> ProxyConfig | None:
    section_name, duplicate_error = _find_reserved_section(config, "Proxy", errors)
    if duplicate_error or section_name is None:
        return None
    section = config[section_name]
    test_cmd = section.get("test_cmd", "").strip() or None
    reload_cmd = section.get("reload_cmd", "").strip() or None
    raw_timeout = section.get("timeout", "").strip()

    proxy_ok = True
    for key_name, cmd_value in (("test_cmd", test_cmd), ("reload_cmd", reload_cmd)):
        if cmd_value is None:
            continue
        try:
            tokens = shlex.split(cmd_value)
        except ValueError as exc:
            errors.append(f"[Proxy] invalid '{key_name}' syntax: {exc}.")
            proxy_ok = False
        else:
            if not tokens:
                errors.append(f"[Proxy] invalid '{key_name}': command is empty.")
                proxy_ok = False

    timeout = DEFAULT_PROXY_TIMEOUT
    if raw_timeout:
        try:
            parsed_timeout = float(raw_timeout)
            if not math.isfinite(parsed_timeout) or parsed_timeout <= 0:
                raise ValueError("must be finite and > 0")
            timeout = parsed_timeout
        except ValueError:
            errors.append(
                f"[Proxy] invalid 'timeout' value '{raw_timeout}' (must be a finite positive number)."
            )
            proxy_ok = False

    if not proxy_ok:
        return None
    if test_cmd is None and reload_cmd is None:
        return None
    return ProxyConfig(test_cmd=test_cmd, reload_cmd=reload_cmd, timeout=timeout)


def load_config(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    *,
    check_ssh_files: bool = True,
) -> AppConfig:
    """Load and validate the Sync_SL INI configuration into typed dataclasses.

    Collects all configuration and pre-flight errors across [SSH], server templates,
    and domain sections in a single pass and raises ConfigError if any check fails.
    """
    path = Path(config_path)
    try:
        exists = path.exists()
    except PermissionError as exc:
        raise ConfigError(
            [
                f"Permission denied: cannot access configuration '{path}'. Try running: sudo sync-sl"
            ]
        ) from exc

    if not exists:
        raise ConfigError([f"Configuration file not found: '{path}'."])

    if not os.access(path, os.R_OK):
        raise ConfigError(
            [
                f"Permission denied: cannot read configuration '{path}'. Try running: sudo sync-sl"
            ]
        )

    config = configparser.ConfigParser(interpolation=None)
    try:
        loaded_files = config.read(path, encoding="utf-8")
    except (configparser.Error, OSError) as exc:
        raise ConfigError([f"Failed to parse configuration '{path}': {exc}"]) from exc

    if not loaded_files:
        raise ConfigError([f"Configuration file could not be read: '{path}'."])

    errors: list[str] = []
    warnings: list[str] = []

    ssh_config = _parse_ssh_section(
        config,
        errors,
        warnings,
        check_ssh_files=check_ssh_files,
    )
    proxy_config = _parse_proxy_section(config, errors)

    templates: dict[str, ServerTemplate] = {}
    domain_sections: list[str] = []

    for section_name in config.sections():
        if section_name.lower() in RESERVED_SECTIONS_LOWER:
            continue
        section = config[section_name]
        if _is_template_section(section):
            found_legacy = [k for k in LEGACY_TEMPLATE_KEYS if k in section]
            if found_legacy:
                legacy_list = ", ".join(f"'{k}'" for k in found_legacy)
                errors.append(
                    f"[{section_name}] uses legacy keys {legacy_list}; "
                    f"please update '{path}' to use 'cert' and 'key' instead."
                )
                continue

            raw_cert = section.get("cert", "").strip()
            raw_key = section.get("key", "").strip()
            template_ok = True

            if not raw_cert:
                errors.append(f"[{section_name}] missing required key 'cert'.")
                template_ok = False
            elif not _is_valid_template_filename(raw_cert):
                errors.append(
                    f"[{section_name}] invalid 'cert' filename '{raw_cert}' (must be a single filename without path separators)."
                )
                template_ok = False

            if not raw_key:
                errors.append(f"[{section_name}] missing required key 'key'.")
                template_ok = False
            elif not _is_valid_template_filename(raw_key):
                errors.append(
                    f"[{section_name}] invalid 'key' filename '{raw_key}' (must be a single filename without path separators)."
                )
                template_ok = False

            if template_ok and raw_cert == raw_key:
                errors.append(
                    f"[{section_name}] 'cert' and 'key' cannot use the same filename '{raw_cert}'."
                )
                template_ok = False

            if template_ok:
                templates[section_name] = ServerTemplate(
                    name=section_name,
                    cert=raw_cert,
                    key=raw_key,
                )
        else:
            domain_sections.append(section_name)

    domains: list[DomainConfig] = []
    seen_domains_lower: dict[str, str] = {}
    for domain_name in domain_sections:
        section = config[domain_name]
        domain_ok = True

        domain_key = domain_name.strip().lower()
        if domain_key in seen_domains_lower:
            errors.append(
                f"[{domain_name}] duplicate domain section (conflicts with [{seen_domains_lower[domain_key]}])."
            )
            domain_ok = False
        else:
            seen_domains_lower[domain_key] = domain_name

        if not _is_valid_domain(domain_name):
            errors.append(
                f"[{domain_name}] invalid domain name (expected hostname like 'example.com' or wildcard '*.example.com')."
            )
            domain_ok = False

        values: dict[str, str] = {}
        for field_name in REQUIRED_DOMAIN_FIELDS:
            raw_val = section.get(field_name, "").strip()
            if not raw_val:
                errors.append(f"[{domain_name}] missing or empty field '{field_name}'.")
                domain_ok = False
            values[field_name] = raw_val

        server_name = values["server"]
        template = templates.get(server_name) if server_name else None
        if server_name and template is None:
            available = ", ".join(sorted(templates)) or "none defined"
            errors.append(
                f"[{domain_name}] references unknown server template '{server_name}' (available: {available})."
            )
            domain_ok = False

        host = values["ip"]
        if host and not _is_valid_host(host):
            errors.append(f"[{domain_name}] invalid host/IP '{host}'.")
            domain_ok = False

        port = 0
        raw_port = values["port"]
        if raw_port:
            try:
                port = int(raw_port)
                if not (1 <= port <= 65535):
                    raise ValueError("out of range")
            except ValueError:
                errors.append(
                    f"[{domain_name}] invalid port '{raw_port}' (must be an integer between 1 and 65535)."
                )
                domain_ok = False

        target_path = None
        if values["target_path"]:
            target_path = _validate_absolute_path(values["target_path"])
            if target_path is None:
                errors.append(
                    f"[{domain_name}] invalid target_path '{values['target_path']}' (must be an absolute path without '..')."
                )
                domain_ok = False

        proxy_path_str = None
        if values["proxy_path"]:
            proxy_path_str = _validate_absolute_path(values["proxy_path"])
            if proxy_path_str is None:
                errors.append(
                    f"[{domain_name}] invalid proxy_path '{values['proxy_path']}' (must be an absolute path without '..')."
                )
                domain_ok = False

        if (
            domain_ok
            and template is not None
            and target_path is not None
            and proxy_path_str is not None
        ):
            domains.append(
                DomainConfig(
                    domain=domain_name,
                    server=server_name,
                    template=template,
                    user=values["user"],
                    host=host,
                    port=port,
                    target_path=target_path,
                    proxy_path=Path(proxy_path_str),
                )
            )

    seen_destinations: dict[Path, str] = {}
    for domain_cfg in domains:
        for dest_file in (
            domain_cfg.proxy_path / domain_cfg.template.cert,
            domain_cfg.proxy_path / domain_cfg.template.key,
        ):
            existing_owner = seen_destinations.get(dest_file)
            if existing_owner is not None:
                errors.append(
                    f"[{domain_cfg.domain}] destination path collision on '{dest_file}' "
                    f"(already used by [{existing_owner}])."
                )
            else:
                seen_destinations[dest_file] = domain_cfg.domain

    if not domain_sections:
        warnings.append("No domain sections configured.")

    if errors or ssh_config is None:
        raise ConfigError(errors)

    return AppConfig(
        ssh=ssh_config,
        templates=templates,
        domains=domains,
        proxy=proxy_config,
        warnings=tuple(warnings),
    )
