# Installation and testing

This guide sets up a server in **explicit proxy** mode (one network interface).

## 1. Requirements

| | |
|---|---|
| Operating system | **EL9 / EL10** (AlmaLinux, Rocky Linux, RHEL, Oracle Linux), **Debian 12 / 13**, **Ubuntu 22.04 / 24.04** or a derivative |
| Architecture | x86_64 (amd64) |
| Network | static IP address, Internet access (images, antivirus signatures, block lists) |
| Resources | `small`: 4 GB RAM / 2 vCPU · `medium`: 8 GB / 4 vCPU · `large`: 32 GB / 8–16 vCPU, SSD |

All mdweb components run in Docker containers, so the host distribution only matters for installing Docker.

## 2. Automatic installation (recommended)

```bash
# EL9 / EL10
sudo dnf -y install git
# Debian / Ubuntu
sudo apt-get update && sudo apt-get -y install git

git clone https://github.com/mendark123/mdweb.git
cd mdweb
sudo ./scripts/install.sh
```

The script:
1. detects the distribution and installs **Docker Engine + Compose v2** from Docker's official repository, unless Docker is already installed. On EL it first removes `podman`, `buildah` and `runc`, which conflict with Docker;
2. warns if port 53 is already in use on the server address;
3. creates `.env` with **random passwords**, the server IP address, the local network and a sizing profile chosen from the RAM size. The file is readable only by root.

Options:

| Option | Effect |
|---|---|
| `--profile small\|medium\|large` | force a sizing profile |
| `--mgmt-ip IP` | address for the admin UI and the Technitium console (default: the server IP) |
| `--skip-docker` | do not install Docker (it is already installed in a different way) |
| `--force-env` | recreate `.env` (overwrites the existing one) |

Check `.env` (at least `MDWEB_CA_ORG`, the company name shown in the CA certificate), then start:

```bash
sudo docker compose up -d --build
sudo docker compose ps
sudo docker compose logs -f squid icap-av
```

The first start takes a few minutes: the images are built and ClamAV downloads its signatures.

## 3. Manual installation

If you prefer to install Docker yourself, follow Docker's guide for your distribution ([RHEL](https://docs.docker.com/engine/install/rhel/), [Debian](https://docs.docker.com/engine/install/debian/), [Ubuntu](https://docs.docker.com/engine/install/ubuntu/)), then:

```bash
cp .env.example .env
chmod 600 .env
vi .env          # passwords, IP addresses, networks, profile
docker compose up -d --build
```

Minimum settings in `.env`:

| Variable | Value |
|---|---|
| `MDWEB_PROFILE` | `small`, `medium` or `large` |
| `MDWEB_LISTEN_IP` | the server IP address (avoid `0.0.0.0` if another DNS service runs on the host) |
| `MDWEB_MGMT_IP` | the address for the admin UI; `127.0.0.1` means local access only |
| `MDWEB_ALLOWED_NETS` | the client network(s), e.g. `192.168.10.0/24` |
| `MDWEB_ADMIN_PASSWORD`, `MDWEB_DNS_ADMIN_PASSWORD` | long, different passwords |
| `MDWEB_CA_ORG` | company name (shown in the CA certificate) |

## 4. Distribution notes

**EL9 / EL10**
- SELinux can stay in `enforcing` mode: mdweb uses only named Docker volumes, with no host directories mounted and no Docker socket access.
- `firewalld` can keep its default settings: Docker opens the published ports itself.

**Debian / Ubuntu**
- On Ubuntu, `systemd-resolved` listens on `127.0.0.53:53`. That does not conflict as long as `MDWEB_LISTEN_IP` is the server address and not `0.0.0.0` (the install script sets it correctly).
- If `ufw` is active, note that Docker-published ports bypass `ufw` rules. Restrict access on the network firewall or with `MDWEB_LISTEN_IP` / `MDWEB_MGMT_IP`.

## 5. Ports

| Port | Purpose | Who needs access |
|---|---|---|
| 3128/tcp | proxy | LAN clients |
| 53/udp+tcp | DNS | LAN clients |
| 8443/tcp | admin UI | administrators only |
| 5380/tcp | Technitium console | administrators only |

## 6. Network firewall

So that the proxy cannot be bypassed, on the network firewall:

1. allow outbound 80/443 to the Internet **only** from the mdweb server;
2. allow outbound DNS (53) **only** from the mdweb server;
3. block DNS-over-TLS (853/tcp) and, if possible, known DoH services;
4. hand out the mdweb server as the DNS server via DHCP.

Test without rules 1–3 first and add them once everything works.

## 7. Tests

Replace `IP` with the server address.

**Admin UI:** open `https://IP:8443`. The certificate is self-signed, so accept the warning. Download `mdweb-ca.crt` from the **Dashboard**.

**HTTP through the proxy:**
```bash
curl -I -x http://IP:3128 http://example.com
```

**Inspected HTTPS** (with the downloaded CA):
```bash
curl -I -x http://IP:3128 --cacert mdweb-ca.crt https://example.com
# The certificate issuer must be "mdweb Proxy CA":
curl -v -x http://IP:3128 --cacert mdweb-ca.crt https://example.com 2>&1 | grep -i issuer
```

**Antivirus**, with the EICAR test file (harmless, detected by every antivirus):
```bash
curl -x http://IP:3128 --cacert mdweb-ca.crt https://secure.eicar.org/eicar.com.txt
# You must get the "virus found" page, not the file contents.
docker compose logs icap-av | tail
```

**Blocked domain:** in the UI, under **Blocked domains**, add e.g. `example.org`. After ~5 seconds:
```bash
curl -s -x http://IP:3128 http://example.org | grep -o "Access blocked"
dig @IP example.org     # also blocked in DNS (0.0.0.0 or NXDOMAIN)
```

**Web filter, category:** under **Web filter**, tick *Social networks* and save. Wait until the filter has downloaded the lists (`docker compose logs filter` shows `categories: loaded ...`), then:
```bash
curl -s -x http://IP:3128 --cacert mdweb-ca.crt https://www.facebook.com/ | grep -o "Access blocked"
```
Blocks appear under **Logs > Web filter blocks**.

**Web filter, file type:** add `exe` under *Blocked file types*, then:
```bash
curl -s -x http://IP:3128 --cacert mdweb-ca.crt https://the.earth.li/~sgtatham/putty/latest/w64/putty.exe | grep -o "not allowed"
```

**Groups:** under **Groups**, add your own IP address with the *unrestricted* policy; the two requests above must now pass.

**HTTPS exception:** for a domain listed under **HTTPS exceptions** (e.g. `paypal.com`), the certificate issuer must be the original one, not mdweb. Add your local banks and government sites to this list.

**On a Windows client:** import `mdweb-ca.crt` into *Trusted Root Certification Authorities*, set the proxy to `IP:3128` and browse normally.

## 8. Troubleshooting

```bash
docker compose logs squid        # configuration errors, reloads
docker compose exec squid squid -k parse -f /etc/squid/squid.conf
docker compose exec squid cat /etc/squid/squid.conf
docker compose logs icap-av      # SquidClamav path, clamd connection
docker compose logs admin        # Technitium synchronization
docker compose logs filter       # category download, policy reloads
```

If the `icap-av` image fails to build, open an issue with the output of `docker compose build icap-av`. It is the part most sensitive to package versions.

## 9. Full reset

```bash
docker compose down -v   # also removes the volumes: CA, cache, settings
```

Warning: a new CA must be installed again on every client.
