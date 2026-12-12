# gateway (mdweb-gateway)

Transparent gateway mode, with one or two network interfaces (see [docs/network-modes.md](../../docs/network-modes.md)).

The container runs in the host network namespace and is privileged, because it changes host kernel settings. With `MDWEB_MODE=proxy` it removes its rules and stays idle. With `MDWEB_MODE=gateway` it:

- sets `net.ipv4.ip_forward=1` and turns off ICMP redirects (`send_redirects=0`), which is required with one interface;
- loads the nftables table `inet mdweb` (`gen-rules.sh`):
  - DNS (53) to any other server → Technitium;
  - TCP 80 → Squid `:3129` (`intercept`), TCP 443 → Squid `:3130` (`intercept ssl-bump`), except for `MDWEB_NO_INTERCEPT` destinations;
  - QUIC (UDP 443) and DNS over TLS (853) rejected;
  - masquerade towards the WAN interface, or towards the router with one interface;
  - the transparent proxy ports accept only redirected connections;
- adds an `MDWEB-FWD` chain to Docker's `DOCKER-USER` chain (Docker sets the `FORWARD` policy to `DROP`). Clients may reach anything except the internal Docker network;
- checks every 30 seconds that the rules are still there (a firewall reload can remove them) and re-applies them;
- removes everything when the container stops.

Settings (`.env`): `MDWEB_LAN_IF`, `MDWEB_WAN_IF`, `MDWEB_LAN_SUBNET`, `MDWEB_NO_INTERCEPT`, `MDWEB_BLOCK_QUIC`, `MDWEB_BLOCK_DOT`, `MDWEB_NAT`.

Check the generated rules on the host with `nft list table inet mdweb`.
