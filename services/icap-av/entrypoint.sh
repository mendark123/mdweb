#!/bin/sh
# Generează configurațiile c-icap și SquidClamav din variabile de mediu și pornește c-icap.
set -eu

log() { echo "[mdweb-icap-av] $(date '+%Y-%m-%d %H:%M:%S') $*"; }

CLAMAV_HOST=${MDWEB_CLAMAV_HOST:-clamav}
CLAMAV_PORT=${MDWEB_CLAMAV_PORT:-3310}
THREADS=${CICAP_THREADS_PER_CHILD:-10}
MAX_SCAN_MB=${AV_MAX_SCAN_SIZE_MB:-25}

# SquidClamav are nevoie de adresa IP a lui clamd.
CLAMAV_IP=""
i=0
while [ -z "$CLAMAV_IP" ] && [ $i -lt 30 ]; do
  CLAMAV_IP=$(getent hosts "$CLAMAV_HOST" | awk 'NR==1 {print $1}')
  [ -n "$CLAMAV_IP" ] || { i=$((i + 1)); sleep 2; }
done
[ -n "$CLAMAV_IP" ] || { log "EROARE: nu pot rezolva $CLAMAV_HOST"; exit 1; }

MODULES_DIR=$(dirname "$(find /usr/lib -name 'sys_logger.so' -path '*c_icap*' 2>/dev/null | head -1)" 2>/dev/null || true)
MAGIC_FILE=$(find /etc/c-icap /usr/share -name 'c-icap.magic' 2>/dev/null | head -1 || true)
SC_CONF=$(cat /opt/mdweb/squidclamav-conf-path)

mkdir -p /var/log/mdweb/icap /run/c-icap "$(dirname "$SC_CONF")"
chown icap:icap /var/log/mdweb/icap /run/c-icap

cat > /etc/c-icap/c-icap.conf <<CONF
# GENERAT AUTOMAT de mdweb. Nu edita manual.
PidFile /run/c-icap/c-icap.pid
CommandsSocket /run/c-icap/c-icap.ctl
Port 1344
User icap
Group icap
ServerName mdweb-icap-av
Timeout 300
MaxKeepAliveRequests 100
KeepAliveTimeout 600
StartServers ${CICAP_START_SERVERS:-1}
MaxServers ${CICAP_MAX_SERVERS:-5}
ThreadsPerChild $THREADS
MinSpareThreads $((THREADS / 4 + 1))
MaxSpareThreads $((THREADS / 2 + 2))
MaxRequestsPerChild 0
TmpDir /tmp
MaxMemObject 131072
DebugLevel 1
$( [ -n "$MODULES_DIR" ] && [ "$MODULES_DIR" != "." ] && echo "ModulesDir $MODULES_DIR" )
$( [ -n "$MAGIC_FILE" ] && echo "LoadMagicFile $MAGIC_FILE" )
ServicesDir /opt/mdweb/services
TemplateDir /opt/mdweb/templates
TemplateDefaultLanguage en
RemoteProxyUsers on
RemoteProxyUserHeader X-Authenticated-User
RemoteProxyUserHeaderEncoded off
ServerLog /var/log/mdweb/icap/server.log
AccessLog /var/log/mdweb/icap/access.log
Service squidclamav squidclamav.so
CONF

cat > "$SC_CONF" <<CONF
# GENERAT AUTOMAT de mdweb. Nu edita manual.
maxsize $((MAX_SCAN_MB * 1024 * 1024))
clamd_ip $CLAMAV_IP
clamd_port $CLAMAV_PORT
timeout 1
logredir 0
dnslookup 0
safebrowsing 0
# Fluxurile audio/video nu sunt scanate (ar întârzia redarea).
abortcontent ^video\/
abortcontent ^audio\/
CONF

log "Pornesc c-icap (clamd: $CLAMAV_IP:$CLAMAV_PORT, max scanare: ${MAX_SCAN_MB} MB)"
exec c-icap -N -f /etc/c-icap/c-icap.conf
