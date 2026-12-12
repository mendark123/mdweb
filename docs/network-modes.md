# Network modes

mdweb runs in two modes, selected with `MDWEB_MODE` in `.env`.

## 1. Explicit proxy (`MDWEB_MODE=proxy`), one network interface: **default**

The server is just another host on the network. The existing router or firewall remains the gateway, and browsers are configured to use the proxy.

**Client configuration:**
- GPO (recommended with AD): proxy setting or PAC URL;
- WPAD via DNS (`wpad.<domain>`, served by mdweb) or DHCP;
- manually, for machines outside the domain.

**To prevent bypassing the proxy**, on the network firewall:
- allow outbound 80/443 only from the mdweb server;
- allow outbound DNS only from the mdweb server;
- block known DoH/DoT services.

| Pros | Cons |
|---|---|
| Does not touch existing routing | Can be bypassed if the firewall is not configured |
| Native Kerberos authentication, reports per user | Applications that ignore proxy settings are not filtered |
| If the server goes down, direct access is easy to restore | Clients must be configured (GPO/PAC) |

## 2. Transparent gateway (`MDWEB_MODE=gateway`), two network interfaces: **optional**

The server sits between LAN and WAN and all traffic passes through it.

- `MDWEB_LAN_IF` (e.g. `eth1`): towards users. The server is the gateway and DNS server for the LAN, optionally DHCP too (Technitium).
- `MDWEB_WAN_IF` (e.g. `eth0`): towards the router or ISP, with NAT.
- `nftables` redirects port 53 to Technitium and ports 80/443 to Squid (`intercept` / transparent `ssl-bump`) and blocks DoH/DoT.

**User identification:** Kerberos does not work transparently, so rules are applied per IP address or subnet. Optionally, an AD login page (captive portal) temporarily maps an IP address to a user.

| Pros | Cons |
|---|---|
| Cannot be bypassed | Single point of failure: if the server goes down, the LAN loses Internet access (solution: HA) |
| No client configuration (phones, IoT, guests) | Weaker per-user identification (IP or captive portal) |
| Also filters applications that are not proxy-aware | Some apps with certificate pinning must be excluded |

## Switching modes

The mode can be changed later without reinstalling: change `MDWEB_MODE` (and the interfaces for `gateway`), then restart with `docker compose --profile gateway up -d`. The `gateway` container applies the `nftables` rules only in `gateway` mode.
