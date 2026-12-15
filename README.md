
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

The installer sets up `/opt/sync-sl/.venv`, installs the `sync-sl` package via `pyproject.toml`, links `/usr/local/bin/sync-sl`, and installs the starter configuration from `config.ini.example` if `/etc/sync-sl/config.ini` does not already exist.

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
sudo sync-sl --config /etc/sync-sl/config.ini
sudo sync-sl --domain example.com --domain api.example.com
sudo sync-sl --dry-run --verbose
sudo sync-sl --force
sudo sync-sl --no-reload
sudo sync-sl --quiet --log-file /var/log/sync-sl.log
sudo sync-sl --no-color
sync-sl --version
```

| Exit Code | Meaning |
| :--- | :--- |
| `0` | All targeted domains succeeded (`Updated` or `Unchanged`) |
| `1` | One or more domains failed during transfer, validation, or deployment |
| `2` | CLI usage error, unknown `--domain`, or configuration pre-flight error |

## Uninstallation

Run the uninstall script:

```bash
sudo ./uninstall.sh
```

The uninstall process removes the application and launcher while preserving the configuration directory.

## Roadmap

- [x] INI configuration parsing
- [x] SSH connectivity
- [x] Remote certificate file retrieval
- [x] Basic certificate deployment
- [x] File permission handling
- [ ] Certificate and private key validation
- [ ] Certificate expiration checks
- [ ] File integrity verification
- [ ] Atomic certificate deployment
- [ ] Reverse proxy configuration testing
- [ ] Automatic Nginx/HAProxy reload
- [ ] Logging and detailed execution reports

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
