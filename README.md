
# Sync_SL

[![CI](https://github.com/inuh22/Sync-SL/actions/workflows/ci.yml/badge.svg)](https://github.com/inuh22/Sync-SL/actions/workflows/ci.yml)

**Centralized SSL/TLS certificate synchronization using Python, SSH, and SFTP.**

Sync_SL is a lightweight Python CLI tool designed to simplify and harden SSL/TLS certificate deployment across multiple Linux servers.

It connects to remote servers through SSH, retrieves certificate and private key files over SFTP, validates them in pure Python using `cryptography`, deploys changes atomically with strict file permissions, and safely tests and reloads your reverse proxy with automatic rollback on failure.

## Features

- **Hardened SSH & SFTP** — Strict key-only authentication, `known_hosts` verification (`RejectPolicy`), per-host SSH connection reuse across multiple domains, explicit connection/SFTP timeouts, symlink-following `stat()` checks, and streaming `1 MiB` size caps via Paramiko.
- **Pure-Python Certificate & Chain Validation** — Powered by `cryptography` (no `openssl` subprocess): verifies PEM integrity, unencrypted private keys, RFC 6125 SAN/wildcard hostname matching, RSA/ECDSA/Ed25519 cert↔key pair matching, leaf non-CA & ordered chain signatures, `serverAuth` EKU, expiry warnings (`--warn-days`), and anti-downgrade protection (`--force`).
- **Secure Staging & Atomic Deployment** — Private `0700` temporary staging, same-filesystem `0600`/`O_NOFOLLOW` temp writes, atomic `os.replace()` swaps, ownership preservation, and automatic pair-level rollback.
- **SHA-256 Idempotency & Permission Repair** — Skips disk writes and proxy reloads when certs are unchanged, and repairs drifted permissions (`0644` cert / `0600` key) in place.
- **Reverse Proxy Test, Reload & Rollback** — Optional `[Proxy]` `test_cmd` / `reload_cmd` (`shell=False` via `shlex.split`) running once per batch when certs change, automatically rolling back all modified domains if `test_cmd` fails.
- **Operator-Friendly `rich` CLI** — Color-coded status badges, live TTY spinners, end-of-run summary table, `-t` config validation, `--dry-run`, `--domain`, `--quiet`, `--log`, semantic exit codes (`0`/`1`/`2`/`130`), and optional `systemd` scheduling.

## How It Works

Sync_SL runs on a central server, such as an AWS EC2 instance hosting a reverse proxy.

It validates its configuration upfront, connects to remote Linux servers where SSL/TLS certificates are stored, stages and cryptographically validates each cert/key pair, deploys changed files atomically, and tests/reloads the reverse proxy.

```text
             Remote Linux Servers
          ┌────────────────────────┐
          │  Server A / B / ...    │
          │  SSL Certificates      │
          └───────────┬────────────┘
                      │
                      │ SSH / SFTP (strict key auth + 1 MiB cap)
                      ▼
┌─────────────────────────────────────────────┐
│                  Sync_SL                    │
│                                             │
│  1. Pre-flight validate config.ini          │
│  2. Fetch cert & key into 0700 stage dir    │
│  3. Validate chain, host, key, EKU, expiry  │
│  4. Diff SHA-256 & atomically swap pairs    │
│  5. Test/reload proxy (rollback on failure) │
│  6. Render Rich summary table & exit code   │
└─────────────────────┬───────────────────────┘
                      │
                      ▼
             ┌──────────────────┐
             │  Reverse Proxy   │
             │  Nginx / HAProxy │
             │  SSL Certificates│
             └──────────────────┘
```

## Requirements

- Linux-based host
- Python 3.10+
- SSH access to remote servers
- SSH key authentication
- SFTP support on remote servers

## Installation

Clone the repository:

```bash
git clone https://github.com/inuh22/Sync-SL.git
cd Sync-SL
```

Run the installer:

```bash
sudo ./install.sh
```

Optional flags:

```bash
# Install and enable the twice-daily systemd timer (03:00 & 15:00)
sudo ./install.sh --with-systemd

# Use a specific Python 3.10+ interpreter
sudo ./install.sh --python /usr/bin/python3.12

# View installer options
./install.sh --help
```

The installer verifies Python 3.10+ and `venv`/`ensurepip` availability, creates (or auto-heals) `/opt/sync-sl/.venv`, upgrades `pip`, installs the `sync-sl` package via `pyproject.toml`, links `/usr/local/bin/sync-sl`, installs `/etc/sync-sl/config.ini` (`0600`) from `config.ini.example` if missing, and runs a post-install smoke test (`sync-sl --version` + core imports) before reporting success.

### Alternative: Install with `pipx`

You can also install the CLI directly from GitHub using `pipx` (requires Python 3.10+ and `git`):

```bash
# System-wide install (recommended so `sudo sync-sl` is on root's PATH; requires pipx >= 1.5)
sudo pipx install --global git+https://github.com/inuh22/Sync-SL.git

# Or per-user install (run with `sync-sl -c /path/to/config.ini` or `sudo ~/.local/bin/sync-sl`)
pipx install git+https://github.com/inuh22/Sync-SL.git
```

> **Note:** `pipx` installs only the `sync-sl` CLI binary—create `/etc/sync-sl/config.ini` manually from `config.ini.example` (with `chmod 600`) or pass `-c /path/to/config.ini`.

### Scheduled Sync (`systemd`)

When installed with `--with-systemd`, `systemd/sync-sl.service` and `systemd/sync-sl.timer` run `sync-sl --no-color` twice daily (`03:00` and `15:00` with up to 15 minutes random delay and `Persistent=true`):

```bash
systemctl list-timers sync-sl.timer
systemctl status sync-sl.timer
journalctl -u sync-sl -n 50 --no-pager
```

## Configuration

The configuration file is located at:

```text
/etc/sync-sl/config.ini
```

See `config.ini.example` in the repository for a sanitized template. Configure your SSH settings, server types (`cert` and `key` filenames), remote paths, and local deployment paths.

Example structure:

```ini
[SSH]
location = /root/.ssh/id_ed25519
known_host = /root/.ssh/known_hosts

# Optional: test and reload reverse proxy only when certificates change
[Proxy]
test_cmd = nginx -t
reload_cmd = systemctl reload nginx

[Forge]
cert = server.crt
key = server.key

[Certbot]
cert = fullchain.pem
key = privkey.pem

[example.com]
server = Certbot
user = deploy
ip = 192.168.1.100
port = 22
target_path = /etc/letsencrypt/live/example.com
proxy_path = /etc/nginx/ssl/example.com
```

**Note:** The filenames and server settings above are examples. Adjust them to match your actual remote certificate layout and deployment environment.

Keep SSH private keys and other credentials outside the repository. Restrict access to the configuration file because it may contain infrastructure information.

## Usage

Run Sync_SL:

```bash
sudo sync-sl
```

### CLI Options

```bash
sync-sl --help
sudo sync-sl -t
sudo sync-sl --config /etc/sync-sl/config.ini
sudo sync-sl --domain example.com --domain api.example.com
sudo sync-sl --dry-run --verbose
sudo sync-sl --warn-days 30
sudo sync-sl --force
sudo sync-sl --no-reload
sudo sync-sl --quiet --log /var/log/sync-sl.log
sudo sync-sl --no-color
sync-sl --version
```

| Exit Code | Meaning |
| :--- | :--- |
| `0` | All targeted domains succeeded (`Updated` or `Unchanged`), or `-t` config test passed |
| `1` | One or more domains failed during transfer, validation, deployment, or proxy reload |
| `2` | CLI usage error, unknown `--domain`, or configuration pre-flight error |
| `130` | Interrupted by user (`Ctrl+C`) |

## Uninstallation

Run the uninstall script:

```bash
sudo ./uninstall.sh
```

Optional flags:

```bash
# Non-interactive uninstall (preserves /etc/sync-sl)
sudo ./uninstall.sh --yes

# Remove application, systemd units, AND /etc/sync-sl configuration
sudo ./uninstall.sh --yes --purge
```

The uninstall process removes `/opt/sync-sl`, `/usr/local/bin/sync-sl`, and any installed `systemd` units while preserving `/etc/sync-sl` by default (unless `--purge` is passed).

## Roadmap

- [x] Modular `src/sync_sl/` package layout with `pyproject.toml`
- [x] INI configuration parsing & upfront pre-flight validation
- [x] Hardened SSH/SFTP connectivity with timeouts & streaming size caps
- [x] Secure `0700` staging & atomic certificate deployment with rollback
- [x] File permission handling (`0644` cert / `0600` key) & drift repair
- [x] Pure-Python certificate, chain, EKU & private key validation (`cryptography`)
- [x] Certificate expiration checks, warnings & anti-downgrade protection
- [x] SHA-256 idempotent change detection
- [x] Reverse proxy configuration testing, graceful reload & automatic rollback
- [x] `rich` CLI UX, structured logging, summary table & semantic exit codes
- [x] Hardened installer, uninstaller & `systemd` scheduled sync
- [x] Comprehensive `pytest` unit/integration suite & GitHub Actions CI

## Development & Testing

Install in editable mode with development and test tools:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Run tests, coverage, linting, type checking, and security scans:

```bash
pytest --cov=sync_sl --cov-report=term-missing --cov-fail-under=85
ruff check src tests
mypy src/sync_sl
bandit -r src/sync_sl -c pyproject.toml
```

## Technologies

- **Python 3.10+** — Application logic and `pyproject.toml` packaging
- **Paramiko** — Hardened SSH and SFTP connectivity
- **cryptography** — Pure-Python X.509 certificate, chain, EKU, and private key validation
- **Rich** — Color-coded CLI UX, spinners, structured logging, and summary tables
- **Linux / `systemd`** — Deployment environment and scheduled synchronization

## Operational Note

Before enabling unattended scheduled runs (`sudo ./install.sh --with-systemd`), verify your SSH key permissions (`0600`), validate your configuration with `sudo sync-sl -t`, and preview a full sync with `sudo sync-sl --dry-run --verbose`.

## License

MIT
