#!/bin/sh
# mdweb-gateway: turns the host into a transparent filtering gateway.
#
# - enables IPv4 forwarding and disables ICMP redirects (with one network
#   interface the kernel would otherwise tell clients to use the router directly)
# - loads the nftables table "inet mdweb" (DNS/HTTP/HTTPS redirection, NAT,
#   QUIC and DNS-over-TLS blocking)
# - allows forwarding in Docker's DOCKER-USER chain (Docker sets the FORWARD
#   policy to DROP)
# - re-applies everything if it disappears (e.g. a firewall reload) and removes
#   it when the container stops
set -eu

[ -z "${MDWEB_TIMEZONE:-}" ] || [ ! -e "/usr/share/zoneinfo/$MDWEB_TIMEZONE" ] || export TZ="$MDWEB_TIMEZONE"

log() { echo "[mdweb-gateway] $(date '+%Y-%m-%d %H:%M:%S') $*"; }
is_true() {
  case "$(echo "${1:-}" | tr 'A-Z' 'a-z')" in true|1|yes|on) return 0 ;; *) return 1 ;; esac
}

MODE=$(echo "${MDWEB_MODE:-proxy}" | tr 'A-Z' 'a-z')
LAN_IF=${MDWEB_LAN_IF:-}
WAN_IF=${MDWEB_WAN_IF:-}
INTERVAL=${MDWEB_GATEWAY_CHECK_INTERVAL:-30}
IPT=""

# iptables flavour used by Docker on this host (nft or legacy)
for c in iptables-nft iptables-legacy; do
  if $c -w -S DOCKER-USER >/dev/null 2>&1; then IPT="$c -w"; break; fi
done

cleanup() {
  log "Removing the gateway rules"
  nft delete table inet mdweb 2>/dev/null || true
  if [ -n "$IPT" ]; then
    while $IPT -D DOCKER-USER -m comment --comment mdweb-gateway -i "$LAN_IF" -j MDWEB-FWD 2>/dev/null; do :; done
    while $IPT -D DOCKER-USER -m comment --comment mdweb-gateway -o "$LAN_IF" -j MDWEB-FWD 2>/dev/null; do :; done
    $IPT -F MDWEB-FWD 2>/dev/null || true
    $IPT -X MDWEB-FWD 2>/dev/null || true
  fi
}

idle() {
  # Nothing to do: wait for "docker compose stop" without restarting in a loop.
  trap 'exit 0' TERM INT
  while :; do sleep 3600 & wait $! || true; done
}

if [ "$MODE" != "gateway" ]; then
  log "MDWEB_MODE=$MODE: gateway mode is off, nothing to do"
  cleanup
  idle
fi

[ -n "$LAN_IF" ] || { log "ERROR: set MDWEB_LAN_IF in .env"; idle; }
ip link show "$LAN_IF" >/dev/null 2>&1 || { log "ERROR: interface $LAN_IF not found"; idle; }
if [ -n "$WAN_IF" ] && [ "$WAN_IF" != "$LAN_IF" ]; then
  ip link show "$WAN_IF" >/dev/null 2>&1 || { log "ERROR: interface $WAN_IF not found"; idle; }
else
  WAN_IF=""
fi

# Address of mdweb on the LAN side
LAN_IP=$(ip -4 -o addr show dev "$LAN_IF" | awk '{split($4, a, "/"); print a[1]; exit}')
[ -n "$LAN_IP" ] || { log "ERROR: $LAN_IF has no IPv4 address"; idle; }

# Client networks: MDWEB_LAN_SUBNET, or the networks configured on the LAN interface
LAN_NETS=$(echo "${MDWEB_LAN_SUBNET:-}" | tr ',' ' ' | xargs)
if [ -z "$LAN_NETS" ]; then
  LAN_NETS=$(ip -4 -o route show dev "$LAN_IF" scope link proto kernel | awk '{print $1}' | xargs)
fi
[ -n "$LAN_NETS" ] || { log "ERROR: cannot determine the LAN networks; set MDWEB_LAN_SUBNET"; idle; }

sysctls() {
  echo 1 > /proc/sys/net/ipv4/ip_forward || return 1
  for k in all default "$LAN_IF"; do
    echo 0 > "/proc/sys/net/ipv4/conf/$k/send_redirects" || return 1
  done
}

docker_user_rules() {
  [ -n "$IPT" ] || return 0
  $IPT -N MDWEB-FWD 2>/dev/null || $IPT -F MDWEB-FWD || return 1
  for n in $LAN_NETS; do
    # LAN -> anywhere except the Docker network (containers stay protected)
    $IPT -A MDWEB-FWD -i "$LAN_IF" -s "$n" ! -d "$MDWEB_DOCKER_SUBNET" -j ACCEPT || return 1
    $IPT -A MDWEB-FWD -o "$LAN_IF" -d "$n" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT || return 1
  done
  $IPT -A MDWEB-FWD -j RETURN || return 1
  $IPT -C DOCKER-USER -m comment --comment mdweb-gateway -i "$LAN_IF" -j MDWEB-FWD 2>/dev/null \
    || $IPT -I DOCKER-USER 1 -m comment --comment mdweb-gateway -i "$LAN_IF" -j MDWEB-FWD
  $IPT -C DOCKER-USER -m comment --comment mdweb-gateway -o "$LAN_IF" -j MDWEB-FWD 2>/dev/null \
    || $IPT -I DOCKER-USER 1 -m comment --comment mdweb-gateway -o "$LAN_IF" -j MDWEB-FWD
}

apply() {
  sysctls || { log "ERROR: cannot change kernel settings (is the container privileged?)"; return 1; }
  export LAN_IF WAN_IF LAN_IP LAN_NETS
  export DNS_IP="${MDWEB_DNS_IP:?}" DOCKER_SUBNET="${MDWEB_DOCKER_SUBNET:?}"
  export NO_INTERCEPT="${MDWEB_NO_INTERCEPT:-}" BLOCK_QUIC="${MDWEB_BLOCK_QUIC:-true}"
  export BLOCK_DOT="${MDWEB_BLOCK_DOT:-true}" NAT="${MDWEB_NAT:-true}"
  [ -n "$NO_INTERCEPT" ] || unset NO_INTERCEPT
  # Note: "set -e" does not apply inside a function called with "||", so every
  # step is checked explicitly.
  if ! /opt/mdweb/gen-rules.sh > /run/mdweb.nft || [ ! -s /run/mdweb.nft ]; then
    log "ERROR: cannot generate the ruleset"
    return 1
  fi
  if ! nft -c -f /run/mdweb.nft; then
    log "ERROR: the generated ruleset is not valid:"
    cat /run/mdweb.nft
    return 1
  fi
  nft -f /run/mdweb.nft || { log "ERROR: nft could not load the ruleset"; return 1; }
  docker_user_rules || { log "ERROR: could not add the DOCKER-USER rules"; return 1; }
}

applied_ok() {
  nft list table inet mdweb >/dev/null 2>&1 || return 1
  [ -z "$IPT" ] || $IPT -C DOCKER-USER -m comment --comment mdweb-gateway -i "$LAN_IF" -j MDWEB-FWD 2>/dev/null
}

trap 'cleanup; exit 0' TERM INT

if [ -n "$WAN_IF" ]; then
  log "Two interfaces: LAN $LAN_IF ($LAN_IP, clients $LAN_NETS) -> WAN $WAN_IF"
else
  log "One interface: $LAN_IF ($LAN_IP, clients $LAN_NETS); the router stays the next hop to the Internet"
fi
[ -n "$IPT" ] || log "Docker's DOCKER-USER chain not found: forwarding rules for Docker skipped"

apply || { log "Gateway rules NOT applied"; idle; }
log "Gateway rules applied (DNS -> ${MDWEB_DNS_IP}, HTTP -> :3129, HTTPS -> :3130, QUIC blocked: ${MDWEB_BLOCK_QUIC:-true}, DoT blocked: ${MDWEB_BLOCK_DOT:-true})"

while :; do
  sleep "$INTERVAL" &
  wait $! || true
  if ! applied_ok; then
    log "Rules missing (firewall reload?), applying again"
    apply || log "Gateway rules NOT applied"
  fi
done
