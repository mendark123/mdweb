# squid

The project's Squid image: Squid built with OpenSSL for SSL-Bump, internal CA generation, peek-and-splice, Kerberos/LDAP authentication (stage 3) and `intercept` mode for the gateway (stage 5).

- `gen-squid-conf.sh` generates `squid.conf` from environment variables and the policy files in `/etc/mdweb/squid/` (written by `mdweb-admin`).
- Runs in the host network namespace: transparent mode needs the original destination of intercepted connections, and the proxy sees the real client addresses. Ports: `3128` (explicit proxy), plus `3129`/`3130` (transparent HTTP/HTTPS) in gateway mode.
- HTTPS is decrypted only for the networks listed under **HTTPS inspection** (`bump_networks.txt`). For other clients the server name (SNI) is checked: blocked domains with an ACL, and categories with the `mdweb-sni-check` helper (`helper/`, Go), which asks `mdweb-filter` through its check API.
- `entrypoint.sh` creates the CA on first start, then checks every few seconds whether the configuration or the policy files changed and runs `squid -k reconfigure` (only after `squid -k parse` succeeds).
