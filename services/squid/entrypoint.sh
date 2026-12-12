#!/bin/sh
# Starts Squid and reconfigures it automatically when the policies written
# by mdweb-admin change (no Docker socket access needed).
set -eu

SSL_DIR=/var/lib/mdweb/ssl
CA_PUBLIC_DIR=/var/lib/mdweb/ca-public
CONF=/etc/squid/squid.conf
INTERVAL=${MDWEB_RELOAD_INTERVAL:-5}

# Local time for logs and error pages
if [ -n "${MDWEB_TIMEZONE:-}" ] && [ -e "/usr/share/zoneinfo/$MDWEB_TIMEZONE" ]; then
  export TZ="$MDWEB_TIMEZONE"
fi

log() { echo "[mdweb-squid] $(date '+%Y-%m-%d %H:%M:%S') $*"; }

mkdir -p "$SSL_DIR/private" "$CA_PUBLIC_DIR" /var/log/mdweb/squid /var/spool/squid /run/squid

# --- Internal CA for HTTPS inspection --------------------------------------
if [ ! -s "$SSL_DIR/private/ca.pem" ]; then
  log "Generating the internal CA (RSA 4096, valid for 10 years)..."
  openssl req -new -x509 -nodes -sha256 -days 3650 -newkey rsa:4096 \
    -subj "/O=${MDWEB_CA_ORG:-mdweb}/CN=${MDWEB_CA_CN:-mdweb Proxy CA}" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$SSL_DIR/private/ca.key" -out "$SSL_DIR/private/ca.crt" 2>/dev/null
  cat "$SSL_DIR/private/ca.key" "$SSL_DIR/private/ca.crt" > "$SSL_DIR/private/ca.pem"
fi
# Only the public certificate goes into the volume read by mdweb-admin (for download).
cp "$SSL_DIR/private/ca.crt" "$CA_PUBLIC_DIR/mdweb-ca.crt"
chmod 0644 "$CA_PUBLIC_DIR/mdweb-ca.crt"

# --- Database of dynamically generated certificates -----------------------
if [ ! -d "$SSL_DIR/certdb" ]; then
  /usr/lib/squid/security_file_certgen -c -s "$SSL_DIR/certdb" -M "${SQUID_SSL_CERT_CACHE_MB:-16}MB"
fi

# Squid trusts the public CAs and the mdweb CA for its own outgoing connections
# (the DNS block page uses certificates signed by the mdweb CA).
cat /etc/ssl/certs/ca-certificates.crt "$SSL_DIR/private/ca.crt" > /etc/squid/outgoing-ca.pem

chown -R proxy:proxy "$SSL_DIR" /var/log/mdweb/squid /var/spool/squid /run/squid
chmod 0700 "$SSL_DIR/private"
chmod 0600 "$SSL_DIR/private/ca.key" "$SSL_DIR/private/ca.pem"

# --- Configuration ---------------------------------------------------------
fingerprint() {
  # configuration + contents of the policy files
  { cat "$CONF"; cat /etc/mdweb/squid/*.txt 2>/dev/null || true; } | cksum
}

/opt/mdweb/gen-squid-conf.sh > "$CONF"
if ! squid -k parse -f "$CONF" >/tmp/parse.log 2>&1; then
  log "ERROR: the generated configuration is not valid:"
  cat /tmp/parse.log
  exit 1
fi

if [ "${SQUID_DISK_CACHE_MB:-0}" -gt 0 ] 2>/dev/null && [ ! -e /var/spool/squid/rock ]; then
  log "Initializing the disk cache (${SQUID_DISK_CACHE_MB} MB)..."
  squid -z --foreground -f "$CONF"
fi

rm -f /run/squid/squid.pid
log "Starting Squid (workers=${SQUID_WORKERS:-1}, SSL-Bump=${MDWEB_SSL_BUMP:-true})"
squid --foreground -f "$CONF" &
SQUID_PID=$!

stop() {
  log "Stopping Squid..."
  squid -k shutdown -f "$CONF" 2>/dev/null || kill -TERM "$SQUID_PID" 2>/dev/null || true
  wait "$SQUID_PID" 2>/dev/null || true
  exit 0
}
trap stop TERM INT

LAST=$(fingerprint)
LAST_ROTATE=$(date +%Y%m%d)

# --- Watch loop -------------------------------------------------------------
while kill -0 "$SQUID_PID" 2>/dev/null; do
  sleep "$INTERVAL" &
  wait $! || true

  /opt/mdweb/gen-squid-conf.sh > "$CONF.new" || { log "ERROR while generating the configuration"; continue; }
  NEW=$({ cat "$CONF.new"; cat /etc/mdweb/squid/*.txt 2>/dev/null || true; } | cksum)
  if [ "$NEW" != "$LAST" ]; then
    if squid -k parse -f "$CONF.new" >/tmp/parse.log 2>&1; then
      mv "$CONF.new" "$CONF"
      squid -k reconfigure -f "$CONF" && log "Configuration reloaded"
      LAST=$NEW
    else
      log "ERROR: the new configuration is not valid, keeping the previous one:"
      cat /tmp/parse.log
      LAST=$NEW   # do not repeat the error every cycle; retry on the next change
    fi
  fi

  TODAY=$(date +%Y%m%d)
  if [ "$TODAY" != "$LAST_ROTATE" ]; then
    squid -k rotate -f "$CONF" && log "Logs rotated"
    LAST_ROTATE=$TODAY
  fi
done

log "Squid stopped unexpectedly"
exit 1
