# gateway

The container for two-network-interface mode (stage 5). It starts only with `docker compose --profile gateway up -d` and runs in the host network namespace with `NET_ADMIN`.

- enables routing and NAT between `MDWEB_LAN_IF` and `MDWEB_WAN_IF`
- redirects port 53 to DNS and ports 80/443 to Squid (transparent)
- blocks known DoH/DoT endpoints

In this mode Squid must see the original destination address, so it will also run in the host network namespace (details in stage 5).
