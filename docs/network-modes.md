# Network modes

mdweb always runs as an **explicit proxy**. Optionally it can also act as a **transparent gateway**, so that clients that only have mdweb as their default gateway are filtered too. Both work at the same time on the same server.

| `MDWEB_MODE` | What clients can do |
|---|---|
| `proxy` (default) | use the proxy configured in the browser (GPO, PAC, WPAD or manually) |
| `gateway` | the above, **and** use mdweb as default gateway with no proxy configured |

## Explicit proxy

The server is just another host on the network; the existing router or firewall stays the gateway. Browsers are configured to use `SERVER:3128`.

**Client configuration:**
- GPO (recommended with AD): proxy setting or PAC URL;
- WPAD via DNS or DHCP;
- manually, for machines outside the domain.

**Stopping users from changing the proxy:**
- Windows / Edge / Chrome: GPO *Prevent changing proxy settings* (Chrome also has its own `ProxySettings` policy);
- Firefox: the `Proxy` policy with `"Locked": true`.

GPO does not reach phones, personal laptops or portable browsers. **The real protection is the network firewall:** allow outbound 80/443 only from the mdweb server. Anyone who removes the proxy then simply has no Internet access.

| Pros | Cons |
|---|---|
| Does not touch existing routing | Can be bypassed if the firewall is not configured |
| Native Kerberos authentication, reports per user (stage 3) | Applications that ignore proxy settings are not filtered |
| If the server goes down, direct access is easy to restore | Clients must be configured (GPO/PAC) |

## Transparent gateway

Clients get the mdweb address as **default gateway** (and DNS server), usually through DHCP. mdweb then:
- redirects web traffic (TCP 80/443) to Squid, so the web filter and the antivirus apply;
- redirects DNS (53) sent to any other server to Technitium;
- blocks QUIC (UDP 443), so browsers fall back to HTTPS over TCP, which can be filtered;
- blocks DNS over TLS (853);
- forwards all other traffic (mail, VPN, RDP, ...) with NAT.

Internal destinations (`MDWEB_NO_INTERCEPT`, private networks by default) are reached directly, without the proxy.

### One network interface

```
 clients ──► mdweb (gateway) ──► existing router ──► Internet
   (same network)
```

mdweb sits on the same network as the clients and the router. Its own default route stays the router. Set in `.env`:

```
MDWEB_MODE=gateway
MDWEB_LAN_IF=eth0      # the only interface
MDWEB_WAN_IF=          # empty
```

The `gateway` container turns off ICMP redirects. Otherwise the kernel would tell clients to talk to the router directly, because it is on the same network, and filtering would be bypassed. Traffic to the Internet leaving mdweb is masqueraded, so replies come back through mdweb. Traffic to internal networks is not.

Traffic enters and leaves through the same interface, so the available bandwidth is about half of the link speed. With a 1 Gbps link this is plenty for small and medium sites.

### Two network interfaces

```
 clients ──► LAN (eth1) mdweb (eth0) WAN ──► router / ISP ──► Internet
```

```
MDWEB_MODE=gateway
MDWEB_LAN_IF=eth1
MDWEB_WAN_IF=eth0
```

The server's default route must go through the WAN interface.

### HTTPS and the CA certificate

Decrypting HTTPS requires every client to trust the mdweb CA, in both modes. Devices where the CA cannot be installed (phones, guests) should not be decrypted. Under **HTTPS inspection** in the admin UI, list only the networks whose clients trust the CA. For the other clients, HTTPS is filtered by server name (SNI):

| For clients... | that trust the CA (decrypted) | without the CA (server name only) |
|---|---|---|
| Blocked domains, categories, groups, schedules | ✓ | ✓ |
| DNS filtering | ✓ | ✓ |
| Antivirus on HTTPS downloads | ✓ | ✗ |
| File type rules on HTTPS | ✓ | ✗ |
| Block page | ✓ | ✗ (the connection fails) |

Plain HTTP is always fully filtered.

### Things to know

- **Bypass:** a user can still set the real router as their gateway by hand. As with the proxy, the firewall must accept Internet traffic only from mdweb.
- **Single point of failure:** if mdweb goes down, clients that use it as gateway lose Internet access.
- **Identification by IP:** there is no Kerberos login in transparent mode, so rules apply per IP address or network. A captive portal with AD login is planned.
- **Connections from other internal networks** (RDP or SSH from another subnet or a VPN) reach a client directly through the router, while the client's reply goes through mdweb. This works because traffic to internal networks (`MDWEB_NO_INTERCEPT`) is forwarded without NAT. If the router is a stateful firewall that drops such asymmetric traffic, give those networks a route through mdweb on the router, or keep the clients that must be reachable on the router as gateway.
- **IPv6** is not filtered in transparent mode. Disable IPv6 router advertisements on the LAN, or block IPv6 to the Internet on the firewall, so that clients do not bypass mdweb over IPv6.
- **Applications with pinned certificates** (some banking apps, updaters) refuse the mdweb certificate. Add them to the HTTPS exceptions.
- **Host firewall:** `scripts/install.sh --mode gateway` opens the proxy ports and allows forwarding in firewalld or ufw.

## Switching modes

```bash
sudo ./scripts/install.sh --mode gateway                       # one interface
sudo ./scripts/install.sh --mode gateway --lan-if eth1 --wan-if eth0
sudo ./scripts/install.sh --mode proxy                         # back to proxy only
sudo docker compose up -d                                      # apply
```

With an existing `.env`, the script only changes the mode settings. Passwords and other settings are kept. The `gateway` container always runs. In `proxy` mode it removes its rules and does nothing; it also removes them when it stops.
