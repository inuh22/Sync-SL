import os
import shutil
import subprocess
from pathlib import Path

import paramiko

from sync_sl.ini_parser import ALLOWED_SERVERS, DEFAULT_CONFIG_PATH, load_config

CERT_FILE_MODE = 0o644
KEY_FILE_MODE = 0o600
TEMPLATE_FILE_ROLES = (
    ("cert", CERT_FILE_MODE),
    ("key", KEY_FILE_MODE),
)


def main(config_path: str = DEFAULT_CONFIG_PATH) -> None:
    """Run SSL/TLS certificate synchronization for all configured domains."""
    print("Effective UID:", os.geteuid())
    config, domains = load_config(config_path)

    ssh_key = config["SSH"]["location"]
    known_hosts = config["SSH"]["known_host"]

    for domain, domain_cfg in domains.items():
        client = paramiko.SSHClient()
        client.load_system_host_keys(filename=known_hosts)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())

        try:
            client.connect(
                hostname=domain_cfg["ip"],
                port=int(domain_cfg["port"]),
                username=domain_cfg["user"],
                key_filename=ssh_key,
            )
            sftp = client.open_sftp()
            print(f"-----------------------------\n[/] Connected to {domain}")
            server_type = domain_cfg["server"]

            if server_type not in ALLOWED_SERVERS or server_type not in config:
                print(
                    f"[X] Invalid Server Type Skipping: {domain} > server: {server_type}"
                )
                continue

            for role, file_mode in TEMPLATE_FILE_ROLES:
                ssl_file = config[server_type][role]
                try:
                    target_file = f"{domain_cfg['target_path']}/{ssl_file}"
                    proxy_path = Path(domain_cfg["proxy_path"])
                    proxy_path_file = f"{domain_cfg['proxy_path']}/{ssl_file}"
                    sftp.stat(target_file)
                    local_file = f"/tmp/{ssl_file}"
                    print(f"{domain} > File: {ssl_file} exist")

                    try:
                        print(f"Copying {ssl_file} to local /tmp")
                        sftp.get(target_file, local_file)

                        if role == "cert":
                            result = subprocess.run(
                                [
                                    "openssl",
                                    "x509",
                                    "-in",
                                    ssl_file,
                                    "-noout",
                                    "-checkhost",
                                    domain,
                                ],
                                cwd="/tmp",
                                capture_output=True,
                                text=True,
                            )
                            if result.returncode != 0:
                                print(f"[X] Certificate validation failed: {domain}")
                                continue
                            dom_check = result.stdout.strip()
                            if dom_check == f"Hostname {domain} does NOT match certificate":
                                print(f"[X] Skipping {dom_check}")
                                continue

                        print(f"Making Directory: {proxy_path}/")
                        proxy_path.mkdir(parents=True, exist_ok=True)

                        if os.path.exists(local_file):
                            shutil.copy(local_file, proxy_path_file)
                            os.chmod(proxy_path_file, file_mode)
                            print(f"Removing: {domain} > {local_file}")
                            os.remove(local_file)

                    except (paramiko.SFTPError, OSError) as error:
                        print(f"[X] Skipping: {domain} > {error}")

                except (paramiko.SFTPError, OSError) as p_error:
                    print(f"Skipping {domain} > {ssl_file}: {p_error}")

        except (paramiko.SSHException, OSError, ValueError) as error:
            print(f"Connection failed for {domain}: {error}")
        finally:
            client.close()


if __name__ == "__main__":
    main()
