# Roadmap

## Stage 0: skeleton ✅
- [x] Project layout, GPL-3.0 license, documentation
- [x] `docker-compose.yml` with all services declared
- [x] Sizing profiles (`small`, `medium`, `large`)

## Stage 1: MVP ✅ (tested on AlmaLinux 10)
- [x] Squid image with SSL-Bump, internal CA generation, peek-and-splice, exception list
- [x] Automatic Squid reconfiguration when policies change (no Docker socket access)
- [x] c-icap + SquidClamav image, connected to `clamd`
- [x] Configurable ICAP chain: ClamAV + optional commercial antivirus
- [x] Technitium with default block lists (malware, ads) and API synchronization
- [x] Minimal `mdweb-admin`: local login, blocked domains, HTTPS exceptions, logs, CA download
- [x] Proxy block page
- [x] Install script for EL9, EL10, Debian and Ubuntu
- [x] Full test on a live server (AlmaLinux 10, explicit proxy)
- [x] Block page for DNS as well (Technitium answers blocked domains with the mdweb address)
- [x] Custom "threat detected" page
- [x] Global allowed list also in DNS (Technitium allowed zone)
- [x] Technitium console on HTTPS (port 53443), HTTP only locally

## Stage 2: content filter (`mdweb-filter`) ✅ (tested on AlmaLinux 10)
- [x] ICAP server in Go (REQMOD/RESPMOD, preview, 204, keep-alive)
- [x] URL categories (UT1 Toulouse), downloaded and refreshed daily; only enabled categories are loaded in memory
- [x] Allowed sites list (never filtered), with OS update sites by default
- [x] Blocking by file extension (URL and download name) and MIME type
- [x] Groups by network/IP or user name, with `default` or `unrestricted` policy
- [x] Time-based rules (also across midnight)
- [x] Block page with the reason, and a log of web filter blocks in the admin UI
- [x] Several named filters (policies) with their own categories, file types, schedules and sites

## Stage 3: Active Directory
- [ ] Kerberos in Squid (keytab, `negotiate_kerberos_auth`), LDAP as fallback
- [ ] AD groups in policies
- [ ] AD login for administrators, with roles

## Stage 4: content analysis (written, testing on a server)
- [x] HTML analysis with weighted phrases (adult, gambling, drugs; English and Romanian), custom phrases, threshold per filter
- [x] gzip/deflate decoding, Brotli when available, Accept-Encoding rewriting
- [x] Enforced SafeSearch (Google, Bing, DuckDuckGo) and YouTube restricted mode, per filter
- [x] Extra category lists (HaGeZi presets, custom lists) merged with UT1
- [ ] More phrase categories (violence, hate, weapons)

## Stage 5: transparent gateway mode (one or two network interfaces) (tested with one interface)
- [x] Explicit proxy and transparent mode at the same time
- [x] `gateway` container: nftables, NAT, DNS/HTTP/HTTPS redirect, QUIC and DoT blocking, no ICMP redirects, DOCKER-USER rules, self-healing, cleanup
- [x] Squid in the host network namespace, `intercept` ports and transparent SSL-Bump
- [x] HTTPS decryption per network; server name (SNI) filtering with categories for the other clients
- [x] Installer: `--mode gateway`, `--lan-if`, `--wan-if`, firewalld/ufw
- [ ] Test: two interfaces, and clients without decryption (server name filtering)
- [ ] Captive portal with AD login
- [ ] IPv6 in transparent mode

## Stage 6: production
- [ ] Reports and alerting
- [ ] Commercial antivirus in the ICAP chain, configurable from the UI
- [ ] Configuration backup and restore
- [ ] Multiple nodes (high availability), load testing for ~1000 users
- [ ] Web UI translations
