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
3. opens the proxy port in firewalld or ufw, if one of them is active;
4. creates `.env` with **random passwords**, the server IP address, the local network and a sizing profile chosen from the RAM size. The file is readable only by root.

Options:

| Option | Effect |
|---|---|
| `--profile small\|medium\|large` | force a sizing profile |
| `--mgmt-ip IP` | address for the admin UI and the Technitium console (default: the server IP) |
| `--mode proxy\|gateway` | explicit proxy only, or also transparent gateway (see section 4) |
| `--lan-if IF`, `--wan-if IF` | interfaces for gateway mode with two network interfaces |
| `--skip-docker` | do not install Docker (it is already installed in a different way) |
| `--skip-firewall` | do not change firewalld/ufw |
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

Squid runs in the host network namespace, so allow TCP 3128 from the clients in the host firewall yourself (plus 3129/3130 and forwarding in gateway mode).

Minimum settings in `.env`:

| Variable | Value |
|---|---|
| `MDWEB_PROFILE` | `small`, `medium` or `large` |
| `MDWEB_LISTEN_IP` | the server IP address (avoid `0.0.0.0` if another DNS service runs on the host) |
| `MDWEB_MGMT_IP` | the address for the admin UI; `127.0.0.1` means local access only |
| `MDWEB_ALLOWED_NETS` | the client network(s), e.g. `192.168.10.0/24` |
| `MDWEB_ADMIN_PASSWORD`, `MDWEB_DNS_ADMIN_PASSWORD` | long, different passwords |
| `MDWEB_CA_ORG` | company name (shown in the CA certificate) |

## 4. Transparent gateway mode (optional)

To let clients use mdweb as their default gateway as well:

```bash
sudo ./scripts/install.sh --mode gateway                          # one network interface
sudo ./scripts/install.sh --mode gateway --lan-if eth1 --wan-if eth0   # two interfaces
sudo docker compose up -d --build
```

Then give one test client the mdweb address as **gateway and DNS server**, with no proxy configured. Check on the server:

```bash
sudo nft list table inet mdweb       # redirection rules
docker compose logs gateway
```

On the client, `curl -I http://example.com` must go through mdweb (it appears under **Logs**), and a blocked domain must be blocked. For HTTPS, the client must trust the mdweb CA if its network is listed under **HTTPS inspection**. Otherwise HTTPS is filtered by server name only. Read [network-modes.md](network-modes.md) before using this in production (IPv6, single point of failure).

## 5. Distribution notes

**EL9 / EL10**
- SELinux can stay in `enforcing` mode: mdweb uses only named Docker volumes, with no host directories mounted and no Docker socket access.
- `firewalld`: Docker opens the ports it publishes (DNS, admin UI) by itself. Squid runs in the host network, so the install script opens its port (3128, plus 3129/3130 and forwarding in gateway mode).

**Debian / Ubuntu**
- On Ubuntu, `systemd-resolved` listens on `127.0.0.53:53`. That does not conflict as long as `MDWEB_LISTEN_IP` is the server address and not `0.0.0.0` (the install script sets it correctly).
- If `ufw` is active, note that Docker-published ports (DNS, admin UI) bypass `ufw` rules. Restrict access on the network firewall or with `MDWEB_LISTEN_IP` / `MDWEB_MGMT_IP`. The install script allows the Squid ports (and forwarding in gateway mode) in `ufw`.

## 6. Ports

| Port | Purpose | Who needs access |
|---|---|---|
| 3128/tcp | proxy | LAN clients |
| 3129, 3130/tcp | transparent proxy (gateway mode, redirected traffic only) | LAN clients |
| 53/udp+tcp | DNS | LAN clients |
| 80, 443/tcp | block page for domains blocked in DNS | LAN clients |
| 8443/tcp | admin UI | administrators only |
| 53443/tcp | Technitium console (HTTPS) | administrators only |
| 5380/tcp | Technitium console (HTTP), on 127.0.0.1 only | the server itself |

## 7. Network firewall

So that the proxy cannot be bypassed, on the network firewall:

1. allow outbound 80/443 to the Internet **only** from the mdweb server;
2. allow outbound DNS (53) **only** from the mdweb server;
3. block DNS-over-TLS (853/tcp) and, if possible, known DoH services;
4. hand out the mdweb server as the DNS server via DHCP.

Test without rules 1–3 first and add them once everything works.

## 8. Tests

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

**Antivirus**, with the EICAR test file (harmless, detected by every antivirus). The domain is on the public DNS block lists, so first add `secure.eicar.org` under **Allowed** (it is then allowed in DNS too), and remove it after the test:
```bash
curl -x http://IP:3128 --cacert mdweb-ca.crt https://secure.eicar.org/eicar.com.txt
# You must get the "Threat detected" page, not the file contents.
docker compose logs icap-av | tail
```

**Blocked domain:** in the UI, under **Blocked domains**, add e.g. `example.org`. After ~5 seconds:
```bash
curl -s -x http://IP:3128 http://example.org | grep -o "Access blocked"
dig @IP example.org     # also blocked in DNS (0.0.0.0 or NXDOMAIN)
```

**Web filter, category:** under **Web filters**, open *Default*, tick *Social networks* and save. Wait until the filter has downloaded the lists (`docker compose logs filter` shows `categories: loaded ...`), then:
```bash
curl -s -x http://IP:3128 --cacert mdweb-ca.crt https://www.facebook.com/ | grep -o "Access blocked"
```
Blocks appear under **Logs > Web filter blocks**.

**Web filter, file type:** in the *Default* filter, add `exe` under *Blocked file types*, then:
```bash
curl -s -x http://IP:3128 --cacert mdweb-ca.crt https://the.earth.li/~sgtatham/putty/latest/w64/putty.exe | grep -o "not allowed"
```

**Content analysis:** in the *Default* filter, tick *Gambling* under *Content analysis* and save. A betting or casino site that is not in the category lists must show "This page contains gambling (content score ...)"; the phrases that matched are under **Logs > Web filter and DNS blocks**. If ordinary pages are blocked, raise the threshold or add negative phrases.

**SafeSearch and YouTube:** tick *Enforce SafeSearch* and set *YouTube restricted mode* to *Strict*. A Google search must contain `safe=active` in the address, and YouTube must show "Restricted Mode is enabled by your network administrator".

**Category lists:** under **Web filters > Category lists**, every built-in list must show a number of domains a few minutes after the start. A red error means the list could not be downloaded.

**Groups and filters:** under **Web filters**, create a filter (e.g. *Test*) without *Social networks*. Under **Groups**, add your own IP address with that filter: `facebook.com` must now open, while the other rules of *Test* apply. With the *Unrestricted* filter, nothing is filtered (the antivirus still applies).

**Block page for DNS:** a domain from the public block lists, opened in the browser, must show "This site is blocked by the DNS filter" (for HTTPS, if the client trusts the mdweb CA). Check that the DNS answer is the mdweb address: `nslookup doubleclick.net IP`. These blocks appear under **Logs > Web filter and DNS blocks**.

**HTTPS exception:** for a domain listed under **HTTPS exceptions** (e.g. `paypal.com`), the certificate issuer must be the original one, not mdweb. Add your local banks and government sites to this list.

**On a Windows client:** import `mdweb-ca.crt` into *Trusted Root Certification Authorities*, set the proxy to `IP:3128` and browse normally.

## 9. Troubleshooting

```bash
docker compose logs squid        # configuration errors, reloads
docker compose exec squid squid -k parse -f /etc/squid/squid.conf
docker compose exec squid cat /etc/squid/squid.conf
docker compose logs icap-av      # SquidClamav path, clamd connection
docker compose logs admin        # Technitium synchronization
docker compose logs filter       # category download, policy reloads
docker compose logs gateway      # transparent mode rules
```

If the `icap-av` image fails to build, open an issue with the output of `docker compose build icap-av`. It is the part most sensitive to package versions.

## 10. Full reset

```bash
docker compose down -v   # also removes the volumes: CA, cache, settings
```

Warning: a new CA must be installed again on every client.
