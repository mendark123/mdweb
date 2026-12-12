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
- Configured by `mdweb-admin` through its HTTP API: block lists, allowed and blocked domains, per-subnet rules.
- Its own console (port 5380) remains available for advanced settings and is exposed only on the management network.

### Squid
- Image built by the project (`services/squid`) with OpenSSL support for SSL-Bump.
- Authentication: Kerberos (`negotiate_kerberos_auth`) with LDAP as fallback; groups are read from AD.
- `squid.conf` is generated from environment variables and the policy files written by `mdweb-admin`. Do not edit it by hand.
- The container watches the policy files and reconfigures Squid on change, so `mdweb-admin` does not need access to the Docker socket.

### mdweb-filter (ICAP, Go)
- The project's own ICAP server (RFC 3507), for REQMOD and RESPMOD.
- Rules: URL categories (public lists such as UT1 Toulouse), custom lists, MIME types and extensions, HTML analysis with weighted phrases, enforced Safe Search, time-based rules, AD group policies.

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
