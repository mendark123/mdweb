# mdweb

**Open source secure web gateway**: content filtering, ICAP antivirus scanning and DNS filtering, managed from a single web interface.

> Status: **stages 1, 2 and 5 tested on AlmaLinux 10; stage 4 (content analysis, SafeSearch) new** (explicit proxy, and transparent gateway with one network interface). HTTPS-inspecting proxy, ClamAV antivirus, DNS filtering, web filter with URL categories, file type rules, time-based rules and groups, transparent gateway mode, and an admin UI. See the [roadmap](docs/roadmap.md).

## What it does

| Layer | Component | Role |
|---|---|---|
| DNS | [Technitium DNS Server](https://technitium.com/dns/) | Blocks malware, phishing, ad and category domains before any connection is made |
| Proxy | [Squid](https://www.squid-cache.org/) | Web proxy with HTTPS inspection (SSL-Bump) and Active Directory authentication |
| ICAP 1 | `mdweb-filter` (part of this project) | Content filtering: URL categories, page analysis, file types, per-group and time-based rules |
| ICAP 2 | c-icap + SquidClamav + ClamAV | Antivirus scanning of downloads |
| ICAP 3 | any commercial ICAP antivirus (optional) | Kaspersky Scan Engine, ESET, OPSWAT MetaDefender, Sophos, etc. |
| Block page | `mdweb-blockpage` (part of this project) | Shows a block page for domains blocked in DNS, over HTTP and HTTPS |
| Management | `mdweb-admin` (part of this project) | Web UI: filters, groups, lists, HTTPS inspection, logs |

Details in [docs/architecture.md](docs/architecture.md).

## Web filters

Like the policies of commercial gateways, you can create several **named filters**, for example *Accounting*, *Production* or *Guests*. Each one has:
- blocked **URL categories**, from the UT1 lists combined with other public lists (HaGeZi presets for gambling, adult content, social networks, piracy, threats, scams and filter bypass; or any list you add);
- **content analysis**: HTML pages are scored against weighted phrases (English and Romanian) for adult content, gambling and drugs, plus your own phrases, so pages are blocked even on sites that are in no list;
- **SafeSearch** on Google, Bing and DuckDuckGo, and **YouTube restricted mode** (moderate or strict);
- blocked **file types**, **time-based rules**, and its own allowed and blocked sites.

**Groups**, defined by networks, IP addresses or (with AD) user names, decide which filter applies. Global allowed and blocked lists apply to everyone, in the proxy and in DNS.

## Deployment modes

- **Explicit proxy** (always on): browsers use the proxy via GPO, PAC or WPAD. Kerberos authentication against AD works natively (stage 3).
- **Transparent gateway** (optional, `MDWEB_MODE=gateway`): clients may also use mdweb as their default gateway, with **one network interface** (next to the existing router) or **two** (between LAN and WAN). Web and DNS traffic is redirected to the filter; QUIC and DNS over TLS are blocked.
- **HTTPS decryption per network:** clients that trust the mdweb CA are fully inspected; the others (phones, guests) are filtered by server name.

The trade-offs are explained in [docs/network-modes.md](docs/network-modes.md).

## Sizing

Same code, three resource profiles, selected with `MDWEB_PROFILE` in `.env`:

| Profile | Users | File |
|---|---|---|
| `small` | up to ~10 | [config/profiles/small.env](config/profiles/small.env) |
| `medium` | ~50–200 | [config/profiles/medium.env](config/profiles/medium.env) |
| `large` | ~1000 | [config/profiles/large.env](config/profiles/large.env) |

## Supported hosts

Everything runs in Docker containers, so the host only needs Docker Engine with Compose v2:

- **EL9 / EL10**: AlmaLinux, Rocky Linux, RHEL, Oracle Linux
- **Debian 12 / 13**, **Ubuntu 22.04 / 24.04** and their derivatives

## Quick start

```bash
git clone https://github.com/mendark123/mdweb.git
cd mdweb
sudo ./scripts/install.sh      # installs Docker if needed and creates .env with random passwords
sudo docker compose up -d --build
```

Then open `https://SERVER-IP:8443`, download the CA certificate and install it on the clients.

Full guide, including tests: [docs/install.md](docs/install.md).

## Legal note for workplace use

Inspecting employees' HTTPS traffic means processing personal data (GDPR in the EU). Before production use you need a written internal policy and users must be informed. Banking, health and other sensitive sites should be excluded from inspection (`splice`). This note is not legal advice.

## Credits

- URL categories: [Blacklists UT1](https://dsi.ut-capitole.fr/blacklists/index_en.php) by Fabrice Prigent, Université Toulouse Capitole, distributed under a Creative Commons license. The lists are downloaded at run time and are not part of this repository.
- [Squid](https://www.squid-cache.org/), [c-icap](https://c-icap.sourceforge.net/), [SquidClamav](https://squidclamav.darold.net/), [ClamAV](https://www.clamav.net/) and [Technitium DNS Server](https://technitium.com/dns/).

## License

[GPL-3.0](LICENSE).
