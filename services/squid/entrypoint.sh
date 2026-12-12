#!/bin/sh
# Pornește Squid și reîncarcă automat configurația când se schimbă
# politicile scrise de mdweb-admin (fără acces la socket-ul Docker).
set -eu

SSL_DIR=/var/lib/mdweb/ssl
CA_PUBLIC_DIR=/var/lib/mdweb/ca-public
CONF=/etc/squid/squid.conf
INTERVAL=${MDWEB_RELOAD_INTERVAL:-5}

log() { echo "[mdweb-squid] $(date '+%Y-%m-%d %H:%M:%S') $*"; }

mkdir -p "$SSL_DIR/private" "$CA_PUBLIC_DIR" /var/log/mdweb/squid /var/spool/squid /run/squid

# --- CA intern pentru inspecția HTTPS --------------------------------------
if [ ! -s "$SSL_DIR/private/ca.pem" ]; then
  log "Generez CA-ul intern (RSA 4096, valabil 10 ani)..."
  openssl req -new -x509 -nodes -sha256 -days 3650 -newkey rsa:4096 \
    -subj "/O=${MDWEB_CA_ORG:-mdweb}/CN=${MDWEB_CA_CN:-mdweb Proxy CA}" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$SSL_DIR/private/ca.key" -out "$SSL_DIR/private/ca.crt" 2>/dev/null
  cat "$SSL_DIR/private/ca.key" "$SSL_DIR/private/ca.crt" > "$SSL_DIR/private/ca.pem"
fi
# Doar certificatul public ajunge în volumul citit de mdweb-admin (pentru descărcare).
cp "$SSL_DIR/private/ca.crt" "$CA_PUBLIC_DIR/mdweb-ca.crt"
chmod 0644 "$CA_PUBLIC_DIR/mdweb-ca.crt"

# --- Baza de certificate generate dinamic ----------------------------------
if [ ! -d "$SSL_DIR/certdb" ]; then
  /usr/lib/squid/security_file_certgen -c -s "$SSL_DIR/certdb" -M "${SQUID_SSL_CERT_CACHE_MB:-16}MB"
fi

chown -R proxy:proxy "$SSL_DIR" /var/log/mdweb/squid /var/spool/squid /run/squid
chmod 0700 "$SSL_DIR/private"
chmod 0600 "$SSL_DIR/private/ca.key" "$SSL_DIR/private/ca.pem"

# --- Configurația ----------------------------------------------------------
fingerprint() {
  # configurația + conținutul fișierelor de politici
  { cat "$CONF"; cat /etc/mdweb/squid/*.txt 2>/dev/null || true; } | cksum
}

/opt/mdweb/gen-squid-conf.sh > "$CONF"
if ! squid -k parse -f "$CONF" >/tmp/parse.log 2>&1; then
  log "EROARE: configurația generată nu este validă:"
  cat /tmp/parse.log
  exit 1
fi

if [ "${SQUID_DISK_CACHE_MB:-0}" -gt 0 ] 2>/dev/null && [ ! -e /var/spool/squid/rock ]; then
  log "Inițializez cache-ul pe disc (${SQUID_DISK_CACHE_MB} MB)..."
  squid -z --foreground -f "$CONF"
fi

rm -f /run/squid/squid.pid
log "Pornesc Squid (workers=${SQUID_WORKERS:-1}, SSL-Bump=${MDWEB_SSL_BUMP:-true})"
squid --foreground -f "$CONF" &
SQUID_PID=$!

stop() {
  log "Opresc Squid..."
  squid -k shutdown -f "$CONF" 2>/dev/null || kill -TERM "$SQUID_PID" 2>/dev/null || true
  wait "$SQUID_PID" 2>/dev/null || true
  exit 0
}
trap stop TERM INT

LAST=$(fingerprint)
LAST_ROTATE=$(date +%Y%m%d)

# --- Bucla de supraveghere -------------------------------------------------
while kill -0 "$SQUID_PID" 2>/dev/null; do
  sleep "$INTERVAL" &
  wait $! || true

  /opt/mdweb/gen-squid-conf.sh > "$CONF.new" || { log "EROARE la generarea configurației"; continue; }
  NEW=$({ cat "$CONF.new"; cat /etc/mdweb/squid/*.txt 2>/dev/null || true; } | cksum)
  if [ "$NEW" != "$LAST" ]; then
    if squid -k parse -f "$CONF.new" >/tmp/parse.log 2>&1; then
      mv "$CONF.new" "$CONF"
      squid -k reconfigure -f "$CONF" && log "Configurație reîncărcată"
      LAST=$NEW
    else
      log "EROARE: noua configurație nu este validă, o păstrez pe cea veche:"
      cat /tmp/parse.log
      LAST=$NEW   # nu repetăm eroarea la fiecare ciclu; reîncercăm la următoarea schimbare
    fi
  fi

  TODAY=$(date +%Y%m%d)
  if [ "$TODAY" != "$LAST_ROTATE" ]; then
    squid -k rotate -f "$CONF" && log "Loguri rotite"
    LAST_ROTATE=$TODAY
  fi
done

log "Squid s-a oprit neașteptat"
exit 1
