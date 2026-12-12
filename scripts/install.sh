#!/bin/sh
# mdweb host installer
#
# - installs Docker Engine + Compose v2 from Docker's official repository
#   (EL9/EL10: AlmaLinux, Rocky, RHEL, Oracle Linux; Debian, Ubuntu and derivatives)
# - checks that port 53 is free
# - creates .env with random passwords and the detected IP address/network
#
# Usage: sudo ./scripts/install.sh [--profile small|medium|large] [--mgmt-ip IP]
#                                  [--skip-docker] [--force-env]
set -eu

PROFILE=""
MGMT_IP=""
SKIP_DOCKER=0
FORCE_ENV=0

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARNING:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --profile)     PROFILE=${2:-}; shift 2 ;;
    --mgmt-ip)     MGMT_IP=${2:-}; shift 2 ;;
    --skip-docker) SKIP_DOCKER=1; shift ;;
    --force-env)   FORCE_ENV=1; shift ;;
    -h|--help)     usage 0 ;;
    *)             warn "unknown option: $1"; usage 1 ;;
  esac
done

case "$PROFILE" in ""|small|medium|large) ;; *) die "--profile must be small, medium or large" ;; esac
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
# Primary IPv4 address and its interface (the route to the Internet).
ROUTE=$(ip -4 route get 1.1.1.1 2>/dev/null | head -1 || true)
HOST_IP=$(echo "$ROUTE" | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
HOST_IF=$(echo "$ROUTE" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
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

if [ -f "$ENV_FILE" ] && [ "$FORCE_ENV" -eq 0 ]; then
  info ".env already exists, leaving it unchanged (use --force-env to recreate it)"
  ADMIN_PW=""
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
  set_env() { sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; }
  set_env MDWEB_PROFILE "$PROFILE"
  set_env MDWEB_LISTEN_IP "$HOST_IP"
  set_env MDWEB_MGMT_IP "$MGMT_IP"
  set_env MDWEB_ALLOWED_NETS "$ALLOWED_NETS"
  set_env MDWEB_SQUID_SHM "$SHM"
  set_env MDWEB_ADMIN_PASSWORD "$ADMIN_PW"
  set_env MDWEB_DNS_ADMIN_PASSWORD "$DNS_PW"
  chmod 0600 "$ENV_FILE"
  info "Created $ENV_FILE"
fi

# --- SELinux note --------------------------------------------------------------
if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = Enforcing ]; then
  info "SELinux is enforcing: fine, mdweb uses only named Docker volumes."
fi

cat <<EOF

mdweb host preparation finished.

  Server IP:        $HOST_IP
  Admin UI:         https://$MGMT_IP:8443
  Proxy:            $HOST_IP:3128
  Allowed networks: $ALLOWED_NETS
EOF
if [ -n "$ADMIN_PW" ]; then
cat <<EOF
  Admin login:      admin / $ADMIN_PW
                    (also stored in .env, readable only by root)
EOF
fi
cat <<EOF

Review $ENV_FILE (company name for the CA, Active Directory, etc.), then start:

  cd $REPO_DIR
  docker compose up -d --build

EOF
