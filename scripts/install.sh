#!/bin/sh
# mdweb host installer
#
# - installs Docker Engine + Compose v2 from Docker's official repository
#   (EL9/EL10: AlmaLinux, Rocky, RHEL, Oracle Linux; Debian, Ubuntu and derivatives)
# - checks that port 53 is free
# - creates .env with random passwords and the detected IP address/network
# - opens the proxy ports in firewalld/ufw (Squid runs in the host network)
#
# Usage: sudo ./scripts/install.sh [--profile small|medium|large] [--mgmt-ip IP]
#                                  [--mode proxy|gateway] [--lan-if IF] [--wan-if IF]
#                                  [--skip-docker] [--skip-firewall] [--force-env]
set -eu

PROFILE=""
MGMT_IP=""
MODE=proxy
MODE_SET=0
LAN_IF_OPT=""
WAN_IF=""
SKIP_DOCKER=0
SKIP_FIREWALL=0
FORCE_ENV=0

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARNING:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --profile)     PROFILE=${2:-}; shift 2 ;;
    --mgmt-ip)     MGMT_IP=${2:-}; shift 2 ;;
    --mode)        MODE=${2:-}; MODE_SET=1; shift 2 ;;
    --lan-if)      LAN_IF_OPT=${2:-}; shift 2 ;;
    --wan-if)      WAN_IF=${2:-}; shift 2 ;;
    --skip-docker) SKIP_DOCKER=1; shift ;;
    --skip-firewall) SKIP_FIREWALL=1; shift ;;
    --force-env)   FORCE_ENV=1; shift ;;
    -h|--help)     usage 0 ;;
    *)             warn "unknown option: $1"; usage 1 ;;
  esac
done

case "$PROFILE" in ""|small|medium|large) ;; *) die "--profile must be small, medium or large" ;; esac
case "$MODE" in proxy|gateway) ;; *) die "--mode must be proxy or gateway" ;; esac
[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0)"

REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ -f "$REPO_DIR/docker-compose.yml" ] || die "run this script from the mdweb repository"

# --- Distribution ------------------------------------------------------------
[ -r /etc/os-release ] || die "/etc/os-release not found"
# shellcheck disable=SC1091
. /etc/os-release
ID_ALL=" ${ID:-} ${ID_LIKE:-} "
MAJOR=${VERSION_ID%%.*}

FAMILY=""
case "$ID_ALL" in
  *" rhel "*|*" centos "*|*" fedora "*|*" almalinux "*|*" rocky "*|*" ol "*) FAMILY=el ;;
  *" debian "*|*" ubuntu "*) FAMILY=debian ;;
esac
[ -n "$FAMILY" ] || die "unsupported distribution: ${PRETTY_NAME:-$ID}"

if [ "$FAMILY" = el ]; then
  case "$MAJOR" in
    9|10) ;;
    *) die "EL$MAJOR is not supported (EL9 or EL10 required)" ;;
  esac
fi
info "Detected: ${PRETTY_NAME:-$ID} ($FAMILY)"

# --- Docker --------------------------------------------------------------------
have_compose() { command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; }

install_docker_el() {
  info "Removing Podman/runc packages that conflict with Docker (if installed)"
  dnf -y remove podman podman-docker buildah runc >/dev/null 2>&1 || true
  info "Adding the Docker CE repository"
  curl -fsSL https://download.docker.com/linux/rhel/docker-ce.repo -o /etc/yum.repos.d/docker-ce.repo \
    || die "cannot download the Docker repository file"
  info "Installing Docker Engine and Compose"
  dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

install_docker_debian() {
  # Derivatives: use Ubuntu's repository if based on Ubuntu, otherwise Debian's.
  case "$ID_ALL" in
    *" ubuntu "*) DIST=ubuntu; CODENAME=${UBUNTU_CODENAME:-${VERSION_CODENAME:-}} ;;
    *)            DIST=debian; CODENAME=${DEBIAN_CODENAME:-${VERSION_CODENAME:-}} ;;
  esac
  [ -n "$CODENAME" ] || die "cannot determine the release code name"
  info "Removing distribution Docker packages that conflict (if installed)"
  for p in docker.io docker-doc docker-compose podman-docker containerd runc; do
    apt-get -y remove "$p" >/dev/null 2>&1 || true
  done
  info "Adding the Docker CE repository ($DIST $CODENAME)"
  apt-get update
  apt-get -y install ca-certificates curl
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/$DIST/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$DIST $CODENAME stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update
  info "Installing Docker Engine and Compose"
  apt-get -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

if [ "$SKIP_DOCKER" -eq 1 ]; then
  info "Skipping Docker installation (--skip-docker)"
elif have_compose; then
  info "Docker and Compose are already installed: $(docker --version)"
else
  command -v curl >/dev/null 2>&1 || {
    if [ "$FAMILY" = el ]; then dnf -y install curl; else apt-get update && apt-get -y install curl; fi
  }
  if [ "$FAMILY" = el ]; then install_docker_el; else install_docker_debian; fi
  systemctl enable --now docker
  have_compose || die "Docker Compose is not available after installation"
  info "Installed: $(docker --version)"
fi

# --- Network detection ---------------------------------------------------------
# Primary IPv4 address and its interface (the route to the Internet), or the
# address of --lan-if when given (two-interface gateway: the client side).
ROUTE=$(ip -4 route get 1.1.1.1 2>/dev/null | head -1 || true)
HOST_IP=$(echo "$ROUTE" | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
HOST_IF=$(echo "$ROUTE" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
if [ -n "$LAN_IF_OPT" ]; then
  ip link show "$LAN_IF_OPT" >/dev/null 2>&1 || die "interface $LAN_IF_OPT not found"
  HOST_IF=$LAN_IF_OPT
  HOST_IP=$(ip -4 -o addr show dev "$HOST_IF" | awk '{split($4, a, "/"); print a[1]; exit}')
fi
if [ -n "$WAN_IF" ]; then
  ip link show "$WAN_IF" >/dev/null 2>&1 || die "interface $WAN_IF not found"
  [ -n "$LAN_IF_OPT" ] && [ "$LAN_IF_OPT" != "$WAN_IF" ] || die "with --wan-if, also give --lan-if (a different interface)"
fi
[ -n "$HOST_IP" ] || { warn "cannot detect the server IP address; using 0.0.0.0"; HOST_IP=0.0.0.0; }

# Network address of the primary interface, e.g. 192.168.10.5/24 -> 192.168.10.0/24
network_of() {
  echo "$1" | awk -F'[./]' '{
    ip = (($1 * 256 + $2) * 256 + $3) * 256 + $4; bits = $5
    size = 2 ^ (32 - bits); net = ip - (ip % size)
    printf "%d.%d.%d.%d/%d\n", int(net / 16777216) % 256, int(net / 65536) % 256, int(net / 256) % 256, net % 256, bits
  }'
}
ALLOWED_NETS=""
if [ -n "$HOST_IF" ]; then
  CIDR=$(ip -4 -o addr show dev "$HOST_IF" 2>/dev/null | awk -v ip="$HOST_IP" '{split($4, a, "/"); if (a[1] == ip) {print $4; exit}}')
  [ -z "$CIDR" ] || ALLOWED_NETS=$(network_of "$CIDR")
fi
[ -n "$ALLOWED_NETS" ] || ALLOWED_NETS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"
[ -n "$MGMT_IP" ] || MGMT_IP=$HOST_IP
[ "$MGMT_IP" != 0.0.0.0 ] || warn "the admin UI will listen on all addresses; set MDWEB_MGMT_IP in .env to restrict it"

# --- Port 53 -------------------------------------------------------------------
# Docker cannot publish HOST_IP:53 if another service (systemd-resolved, dnsmasq, ...)
# already listens on that address or on a wildcard address. Listeners on other
# specific addresses (such as systemd-resolved on 127.0.0.53) do not conflict.
if command -v ss >/dev/null 2>&1 && ! docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^mdweb-dns$'; then
  BUSY=$(ss -H -lntu 2>/dev/null | awk -v ip="$HOST_IP" '{
      addr = $5; sub(/:53$/, "", addr); if (addr == $5) next
      sub(/%.*/, "", addr)
      if (addr == "0.0.0.0" || addr == "*" || addr == "[::]" || addr == ip || ip == "0.0.0.0") print $5
    }' | sort -u)
  if [ -n "$BUSY" ]; then
    warn "port 53 is already in use on: $(echo "$BUSY" | tr '\n' ' ')"
    warn "Stop that service, or set MDWEB_LISTEN_IP in .env to an address it does not use."
  fi
fi

# --- .env ----------------------------------------------------------------------
ENV_FILE="$REPO_DIR/.env"
random_pw() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24; }

set_env() { sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; }
# $1 = 1 for a new .env: interfaces are always written. For an existing .env
# they change only when --lan-if/--wan-if are given (or are still empty).
set_mode_env() {
  set_env MDWEB_MODE "$MODE"
  CUR_LAN=$(sed -n 's/^MDWEB_LAN_IF=//p' "$ENV_FILE" | head -1)
  if [ "$1" = 1 ] || [ -n "$LAN_IF_OPT" ] || [ -z "$CUR_LAN" ]; then
    set_env MDWEB_LAN_IF "${HOST_IF:-eth0}"
  else
    HOST_IF=$CUR_LAN
  fi
  if [ "$1" = 1 ] || [ -n "$WAN_IF" ]; then
    set_env MDWEB_WAN_IF "$WAN_IF"
  else
    WAN_IF=$(sed -n 's/^MDWEB_WAN_IF=//p' "$ENV_FILE" | head -1)
  fi
  # Addresses shown in the summary come from .env
  HOST_IP=$(sed -n 's/^MDWEB_LISTEN_IP=//p' "$ENV_FILE" | head -1)
  MGMT_IP=$(sed -n 's/^MDWEB_MGMT_IP=//p' "$ENV_FILE" | head -1)
  ALLOWED_NETS=$(sed -n 's/^MDWEB_ALLOWED_NETS=//p' "$ENV_FILE" | head -1)
}

if [ -f "$ENV_FILE" ] && [ "$FORCE_ENV" -eq 0 ]; then
  ADMIN_PW=""
  if [ "$MODE_SET" -eq 1 ]; then
    for k in MDWEB_LAN_IF MDWEB_WAN_IF; do grep -q "^$k=" "$ENV_FILE" || echo "$k=" >> "$ENV_FILE"; done
    set_mode_env 0
    info ".env already exists: only the mode settings were updated (mode: $MODE)"
  else
    info ".env already exists, leaving it unchanged (use --force-env to recreate it)"
    MODE=$(sed -n 's/^MDWEB_MODE=//p' "$ENV_FILE" | head -1)
    MODE=${MODE:-proxy}
    for k in LISTEN_IP:HOST_IP MGMT_IP:MGMT_IP ALLOWED_NETS:ALLOWED_NETS LAN_IF:HOST_IF WAN_IF:WAN_IF; do
      v=$(sed -n "s/^MDWEB_${k%%:*}=//p" "$ENV_FILE" | head -1)
      [ -z "$v" ] || eval "${k#*:}=\$v"
    done
  fi
else
  if [ -z "$PROFILE" ]; then
    MEM_MB=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
    if   [ "$MEM_MB" -lt 6000 ];  then PROFILE=small
    elif [ "$MEM_MB" -lt 24000 ]; then PROFILE=medium
    else PROFILE=large; fi
    info "Selected profile '$PROFILE' based on ${MEM_MB} MB RAM (override with --profile)"
  fi
  SHM=2g; [ "$PROFILE" = large ] && SHM=6g
  ADMIN_PW=$(random_pw)
  DNS_PW=$(random_pw)
  cp "$REPO_DIR/.env.example" "$ENV_FILE"
  set_env MDWEB_PROFILE "$PROFILE"
  set_env MDWEB_LISTEN_IP "$HOST_IP"
  set_env MDWEB_MGMT_IP "$MGMT_IP"
  set_env MDWEB_ALLOWED_NETS "$ALLOWED_NETS"
  set_env MDWEB_SQUID_SHM "$SHM"
  set_env MDWEB_ADMIN_PASSWORD "$ADMIN_PW"
  set_env MDWEB_DNS_ADMIN_PASSWORD "$DNS_PW"
  set_mode_env 1
  chmod 0600 "$ENV_FILE"
  info "Created $ENV_FILE"
fi

# --- Host firewall -------------------------------------------------------------
# Squid runs in the host network namespace, so the host firewall applies to it
# (ports published by Docker, such as DNS and the admin UI, are opened by Docker).
PROXY_PORT=$(sed -n 's/^MDWEB_PROXY_PORT=//p' "$ENV_FILE" | head -1)
PROXY_PORT=${PROXY_PORT:-3128}
PORTS="$PROXY_PORT"
[ "$MODE" != gateway ] || PORTS="$PORTS 3129 3130"
FW_IF=${HOST_IF:-}

if [ "$SKIP_FIREWALL" -eq 1 ]; then
  info "Skipping the host firewall (--skip-firewall). Allow TCP $PORTS from the clients yourself."
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  ZONE=""
  [ -z "$FW_IF" ] || ZONE=$(firewall-cmd --get-zone-of-interface="$FW_IF" 2>/dev/null || true)
  [ -n "$ZONE" ] || ZONE=$(firewall-cmd --get-default-zone)
  info "firewalld: opening TCP $PORTS in zone '$ZONE'"
  for p in $PORTS; do firewall-cmd -q --permanent --zone="$ZONE" --add-port="$p/tcp"; done
  if [ "$MODE" = gateway ]; then
    # Forwarding between clients and the router on the same interface (one NIC)
    firewall-cmd -q --permanent --zone="$ZONE" --add-forward 2>/dev/null \
      || warn "this firewalld version has no --add-forward; allow forwarding in zone $ZONE yourself"
    if [ -n "$WAN_IF" ]; then
      WZONE=$(firewall-cmd --get-zone-of-interface="$WAN_IF" 2>/dev/null || firewall-cmd --get-default-zone)
      if [ "$WZONE" != "$ZONE" ]; then
        info "firewalld: allowing forwarding from zone '$ZONE' to zone '$WZONE' (policy mdweb-forward)"
        firewall-cmd -q --permanent --new-policy=mdweb-forward 2>/dev/null || true
        firewall-cmd -q --permanent --policy=mdweb-forward --add-ingress-zone="$ZONE" 2>/dev/null || true
        firewall-cmd -q --permanent --policy=mdweb-forward --add-egress-zone="$WZONE" 2>/dev/null || true
        firewall-cmd -q --permanent --policy=mdweb-forward --set-target=ACCEPT
      fi
    fi
  fi
  firewall-cmd -q --reload
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  info "ufw: allowing TCP $PORTS${FW_IF:+ on $FW_IF}"
  for p in $PORTS; do
    if [ -n "$FW_IF" ]; then ufw allow in on "$FW_IF" to any port "$p" proto tcp >/dev/null; else ufw allow "$p/tcp" >/dev/null; fi
  done
  if [ "$MODE" = gateway ]; then
    info "ufw: allowing forwarded traffic from the clients${FW_IF:+ on $FW_IF}"
    if [ -n "$FW_IF" ]; then ufw route allow in on "$FW_IF" >/dev/null; else ufw default allow routed >/dev/null; fi
  fi
else
  info "No active firewalld or ufw found: nothing to open on the host firewall"
fi

# --- SELinux note --------------------------------------------------------------
if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = Enforcing ]; then
  info "SELinux is enforcing: fine, mdweb uses only named Docker volumes."
fi

cat <<EOF

mdweb host preparation finished.

  Server IP:        $HOST_IP
  Admin UI:         https://$MGMT_IP:8443
  DNS console:      https://$MGMT_IP:53443 (Technitium, user admin, MDWEB_DNS_ADMIN_PASSWORD in .env)
  Proxy:            $HOST_IP:3128
  Allowed networks: $ALLOWED_NETS
EOF
if [ -n "$ADMIN_PW" ]; then
cat <<EOF
  Admin login:      admin / $ADMIN_PW
                    (also stored in .env, readable only by root)
EOF
fi
if [ "$MODE" = gateway ]; then
if [ -n "$WAN_IF" ]; then IFDESC="LAN $HOST_IF, WAN $WAN_IF"; else IFDESC="one interface: $HOST_IF"; fi
cat <<EOF
  Mode:             explicit proxy + transparent gateway ($IFDESC)
                    Clients can use $HOST_IP as default gateway and DNS server
                    (set it in DHCP). See docs/network-modes.md.
EOF
else
cat <<EOF
  Mode:             explicit proxy (configure browsers with $HOST_IP:$PROXY_PORT)
EOF
fi
cat <<EOF

Review $ENV_FILE (company name for the CA, time zone, Active Directory, etc.), then start:

  cd $REPO_DIR
  docker compose up -d --build

EOF
