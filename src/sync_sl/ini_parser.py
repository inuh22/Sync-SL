import configparser
import os

DEFAULT_CONFIG_PATH = "/etc/sync-sl/config.ini"
SECTION_VARS = ("server", "user", "ip", "port", "target_path", "proxy_path")
ALLOWED_SERVERS = ("Forge", "Certbot")
LEGACY_TEMPLATE_KEYS = ("crt", "fullchain")
REQUIRED_TEMPLATE_KEYS = ("cert", "key")


def load_config(
    config_path: str = DEFAULT_CONFIG_PATH,
) -> tuple[configparser.ConfigParser, dict[str, dict[str, str]]]:
    """Load and validate the Sync_SL INI configuration."""
    if not os.path.exists(config_path):
        raise SystemExit(f"[X] Configuration file not found: {config_path}")

    if not os.access(config_path, os.R_OK):
        raise SystemExit(
            "[X] Permission denied: Cannot read configuration.\n"
            "[!] Try running: sudo sync-sl"
        )

    config = configparser.ConfigParser()
    loaded_files = config.read(config_path)
    if not loaded_files:
        raise SystemExit(f"[X] Configuration file not found: {config_path}")

    # Fail fast if any server template section uses legacy crt/fullchain keys
    for server_section in ALLOWED_SERVERS:
        if server_section not in config:
            continue

        section_data = config[server_section]
        found_legacy = [k for k in LEGACY_TEMPLATE_KEYS if k in section_data]
        if found_legacy:
            legacy_list = ", ".join(f"'{k}'" for k in found_legacy)
            raise SystemExit(
                f"[X] Legacy configuration keys detected in [{server_section}]: {legacy_list}.\n"
                f"[!] Please update {config_path} to use 'cert' and 'key' instead."
            )

        missing_keys = [
            k for k in REQUIRED_TEMPLATE_KEYS if not section_data.get(k, "").strip()
        ]
        if missing_keys:
            missing_list = ", ".join(f"'{k}'" for k in missing_keys)
            raise SystemExit(
                f"[X] Missing required keys in [{server_section}]: {missing_list}.\n"
                f"[!] Each server template must define both 'cert' and 'key'."
            )

    domains: dict[str, dict[str, str]] = {}
    for section in config.sections():
        if section in (*ALLOWED_SERVERS, "SSH"):
            continue

        domain_var: dict[str, str] = {}
        for var in SECTION_VARS:
            field = config[section].get(var)
            if field is None:
                field = "Missing"
            elif not field.strip():
                field = "Empty"
            else:
                field = field.strip()
            domain_var[var] = field

        domains[section] = domain_var

    return config, domains
