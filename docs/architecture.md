# Architecture

```
                       ┌──────────────────────── mdweb server ────────────────────────┐
                       │                                                              │
 Clients ── DNS :53 ───┼──► Technitium DNS ──► forwarders (DoH/DoT)                   │
    │                  │        ▲                                                     │
    │                  │        │ API                                                 │
    └── web :3128 ─────┼──► Squid ── ICAP ──► 1. mdweb-filter   (content)            │
       (or transparent │      │              2. c-icap + ClamAV (antivirus)          │
        in gateway     │      │              3. commercial AV   (optional)           │
        mode)          │      ▼                                                      │
                       │   Internet          mdweb-admin ── configures everything    │
                       │                       │                                     │
                       │                       └── reads Squid/ICAP/DNS logs         │
                       └──────────────────────────────────────────────────────────────┘
```

## Transparent gateway

With `MDWEB_MODE=gateway`, the `gateway` container (host network, privileged) loads nftables rules that redirect TCP 80/443 from the clients to Squid's transparent ports (3129/3130) and DNS to Technitium. It also blocks QUIC and DNS over TLS, masquerades the traffic, and turns off ICMP redirects so that it works with a single interface. Details: [network-modes.md](network-modes.md).

## Request flow

1. The client queries DNS (Technitium). If the domain is blocked, it gets a blocked answer (0.0.0.0 or NXDOMAIN, depending on the Technitium settings).
2. The HTTP/HTTPS request reaches Squid. In proxy mode the user is authenticated with Kerberos (AD); in gateway mode the user is identified by IP address.
3. For HTTPS, Squid decides with *peek-and-splice*: sensitive sites pass through without inspection (`splice`), the rest are decrypted (`bump`) with the organization's internal CA.
4. **REQMOD**: the request goes through `mdweb-filter`, which checks the URL, category, user group and time of day.
5. **RESPMOD**: the response goes, in order, through `mdweb-filter` (content analysis, file type) and then the antivirus (ClamAV and, optionally, a commercial engine). The order is defined by `adaptation_service_chain` in Squid.
6. If any service blocks the request, the user sees the mdweb block page with the reason.

## Components

### Technitium DNS
- Uses the official `technitium/dns-server` image.
- Configured by `mdweb-admin` through its HTTP API: the global blocked and allowed domains, the blocking answer and the console's HTTPS setting.
- Its own console remains available for advanced settings: `https://MGMT_IP:53443` (self-signed certificate). Plain HTTP (5380) is reachable only from the server itself.

### Squid
- Image built by the project (`services/squid`) with OpenSSL support for SSL-Bump.
- Runs in the **host network namespace** and reaches the other services at fixed addresses on the internal Docker network (`MDWEB_DOCKER_NET`.53 DNS, .10 antivirus, .11 web filter, .20 admin).
- HTTPS is decrypted only for the networks chosen under **HTTPS inspection**. For other clients, the server name from the TLS handshake (SNI) is checked against the blocked domains and, through the `mdweb-sni-check` helper and the filter's check API (port 1345), against the categories.
- Authentication: Kerberos (`negotiate_kerberos_auth`) with LDAP as fallback; groups are read from AD.
- `squid.conf` is generated from environment variables and the policy files written by `mdweb-admin`. Do not edit it by hand.
- The container watches the policy files and reconfigures Squid on change, so `mdweb-admin` does not need access to the Docker socket.

### mdweb-filter (ICAP, Go)
- The project's own ICAP server (RFC 3507): services `reqmod` and `respmod` on port 1344. Go standard library only.
- It decides on HTTP headers alone (URL, client, user, `Content-Type`, `Content-Disposition`). It advertises `Preview: 0`, so Squid sends only the headers and the filter answers `204` (allow) or a block page, without the body ever being transferred to it.
- Policy: `/etc/mdweb/filter/policy.json`, written by `mdweb-admin` and reloaded automatically. Groups (networks, IP addresses or user names, first match wins) map clients to the `default` or `unrestricted` policy.
- URL categories: the UT1 lists, downloaded to the `filter-lists` volume and refreshed daily. Only the categories that some rule uses are loaded, in a compact sorted form (a few bytes of overhead per domain).
- Blocks are written to `/var/log/mdweb/filter/blocked.log` (JSON lines), shown in the admin UI.
- **Extra category lists** (`/etc/mdweb/filter/sources.json`, from the admin UI): public domain lists in domains, hosts or AdBlock format, downloaded every 24 hours and merged with UT1 per category.
- **Content analysis** (per filter): for successful `text/html` responses up to 4 MB, the filter asks Squid for the body (`100 Continue`), decodes it (gzip, deflate, Brotli if built in), extracts the visible text and scores it against weighted phrase lists (`phrases/*.txt`, embedded in the binary) and custom phrases. In REQMOD it rewrites `Accept-Encoding` so that servers send gzip. Only pages are delayed until they are read; images, video and downloads are not.
- **SafeSearch** (query parameters for Google, Bing, DuckDuckGo) and **YouTube restricted mode** (`YouTube-Restrict` header on the hosts documented by Google) are added in REQMOD, per filter.
- Planned: AD group policies (stage 3).
- If the filter does not answer, Squid lets traffic through by default (`MDWEB_FILTER_FAIL_OPEN=true`).

### Block page for DNS (`mdweb-blockpage`)
- Technitium answers blocked domains with `MDWEB_LISTEN_IP` (`blockingType=CustomAddress`, set by `mdweb-admin` through the API). The browser then connects to mdweb itself.
- The block page service (same image as the filter, `MDWEB_ROLE=blockpage`) answers on ports 80 and 443. For HTTPS it creates certificates for the requested names, signed by the mdweb CA. Clients that trust the CA see the block page; the others get a certificate warning, and the site stays blocked.
- Background requests (images, scripts: mostly ads) get an empty answer. Page views are logged and shown under **Logs > Web filter and DNS blocks**.

### Antivirus
- `c-icap` + `SquidClamav` as an ICAP service, using `clamd` from the official `clamav/clamav` image.
- Any commercial antivirus that provides an ICAP server can be added to the chain.

### mdweb-admin
- Backend, API and web UI.
- Administrator login via AD/LDAP, with roles (admin, helpdesk, read-only) and an audit log.
- Writes the configuration for Squid, `mdweb-filter`, c-icap and Technitium.
- Centralizes logs and provides search and reports by user, category and threat.

## Scaling

- **Up to ~200 users:** everything on one server.
- **~1000 users:** Squid with several SMP workers, more `clamd` capacity, and `mdweb-filter` is stateless so it can be replicated. Optionally several Squid nodes behind a PAC file with failover, with configuration distributed by `mdweb-admin`. Technitium supports clustering natively.
