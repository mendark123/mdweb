# squid

The project's Squid image: Squid built with OpenSSL for SSL-Bump, internal CA generation, peek-and-splice, Kerberos/LDAP authentication (stage 3) and `intercept` mode for the gateway (stage 5).

- `gen-squid-conf.sh` generates `squid.conf` from environment variables and the policy files in `/etc/mdweb/squid/` (written by `mdweb-admin`).
- `entrypoint.sh` creates the CA on first start, then checks every few seconds whether the configuration or the policy files changed and runs `squid -k reconfigure` (only after `squid -k parse` succeeds).
