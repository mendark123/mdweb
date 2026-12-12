# Roadmap

## Stage 0: skeleton ✅
- [x] Project layout, GPL-3.0 license, documentation
- [x] `docker-compose.yml` with all services declared
- [x] Sizing profiles (`small`, `medium`, `large`)

## Stage 1: MVP (written, testing on a server)
- [x] Squid image with SSL-Bump, internal CA generation, peek-and-splice, exception list
- [x] Automatic Squid reconfiguration when policies change (no Docker socket access)
- [x] c-icap + SquidClamav image, connected to `clamd`
- [x] Configurable ICAP chain: ClamAV + optional commercial antivirus
- [x] Technitium with default block lists (malware, ads) and API synchronization
- [x] Minimal `mdweb-admin`: local login, blocked domains, HTTPS exceptions, logs, CA download
- [x] Proxy block page
- [x] Install script for EL9, EL10, Debian and Ubuntu
- [ ] Full test on a live server
- [ ] Block page for DNS as well (today DNS returns a blocked answer: 0.0.0.0 or NXDOMAIN)
- [ ] Custom "virus found" page

## Stage 2: content filter (`mdweb-filter`)
- [ ] ICAP server in Go (REQMOD/RESPMOD, preview, 204)
- [ ] URL categories (UT1 Toulouse) and custom lists
- [ ] Blocking by MIME type and file extension
- [ ] Group policies and time-based rules

## Stage 3: Active Directory
- [ ] Kerberos in Squid (keytab, `negotiate_kerberos_auth`), LDAP as fallback
- [ ] AD groups in policies
- [ ] AD login for administrators, with roles

## Stage 4: content analysis
- [ ] HTML analysis with weighted phrases
- [ ] Enforced Safe Search (Google, Bing, YouTube restricted mode)

## Stage 5: gateway mode (two network interfaces)
- [ ] `gateway` container: nftables, NAT, DNS/HTTP/HTTPS redirect, DoH/DoT blocking
- [ ] Squid in `intercept` mode and transparent SSL-Bump
- [ ] Captive portal with AD login

## Stage 6: production
- [ ] Reports and alerting
- [ ] Commercial antivirus in the ICAP chain, configurable from the UI
- [ ] Configuration backup and restore
- [ ] Multiple nodes (high availability), load testing for ~1000 users
- [ ] Web UI translations
