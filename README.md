
# Sync_SL

**Centralized SSL/TLS certificate synchronization using Python, SSH, and SFTP.**

Sync_SL is a lightweight Python CLI tool designed to simplify SSL/TLS certificate deployment across multiple Linux servers.

It connects to remote servers through SSH, retrieves certificate files using SFTP, and deploys them to a configured reverse proxy directory. The goal is to centralize certificate management and reduce the need for manual certificate transfers between servers.

## Features

- **SSH Connectivity** — Connect to remote Linux servers using Paramiko.
- **SFTP File Transfer** — Retrieve SSL/TLS certificate files securely over SSH.
- **Multiple Server Support** — Configure multiple remote servers and domains.
- **INI Configuration** — Manage server connections and certificate paths through a centralized configuration file.
- **Certificate Deployment** — Copy retrieved certificates to configured local directories.
- **File Permissions** — Apply appropriate permissions to certificate and private key files.
- **Error Handling** — Report individual server or domain failures without necessarily stopping the entire synchronization process.

## How It Works

Sync_SL runs on a central server, such as an AWS EC2 instance hosting a reverse proxy.

It connects to remote Linux servers where SSL/TLS certificates are stored, retrieves the required files, and deploys them to the reverse proxy's certificate directory.

```text
             Remote Linux Servers
          ┌────────────────────────┐
          │  Server A              │
          │  SSL Certificates      │
          └───────────┬────────────┘
                      │
                      │ SSH / SFTP
                      ▼
┌─────────────────────────────────────────┐
│              Sync_SL                    │
│                                         │
│  1. Read configuration                  │
│  2. Connect to remote servers           │
│  3. Retrieve certificate files         │
│  4. Deploy files to proxy directory     │
│  5. Report synchronization results     │
└─────────────────────┬───────────────────┘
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
git clone https://github.com/YOUR_USERNAME/Sync_SL.git
cd Sync_SL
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

- **Python** — Application logic
- **Paramiko** — SSH and SFTP connectivity
- **ConfigParser** — INI configuration management
- **Linux** — Deployment environment

## Disclaimer

Sync_SL is a personal development project and is still under active development.

It is not yet intended for unattended production use. Review the configuration, SSH permissions, certificate deployment behavior, and failure handling before using it in a production environment.

## License

MIT
