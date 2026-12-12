#!/bin/sh
# Generează squid.conf din variabilele de mediu și din fișierele de politici.
# Scrie rezultatul pe stdout. Folosit de entrypoint.sh, la pornire și la fiecare verificare.
set -eu

POLICY_DIR=/etc/mdweb/squid
DEFAULTS_DIR=/opt/mdweb/defaults

# Fișier de politici: cel generat de mdweb-admin dacă există, altfel cel implicit.
policy_file() {
  if [ -e "$POLICY_DIR/$1" ]; then echo "$POLICY_DIR/$1"; else echo "$DEFAULTS_DIR/$1"; fi
}

# Adresa IP a unui serviciu Docker. Squid folosește Technitium ca DNS,
# care nu cunoaște numele interne Docker, deci le rezolvăm aici.
resolve() {
  getent hosts "$1" 2>/dev/null | awk 'NR==1 {print $1}'
}

is_true() {
  case "$(echo "${1:-}" | tr 'A-Z' 'a-z')" in true|1|yes|da|on) return 0 ;; *) return 1 ;; esac
}

WORKERS=${SQUID_WORKERS:-1}
CACHE_MEM=${SQUID_CACHE_MEM_MB:-256}
DISK_CACHE=${SQUID_DISK_CACHE_MB:-0}
CERT_CACHE=${SQUID_SSL_CERT_CACHE_MB:-16}
ALLOWED_NETS=${MDWEB_ALLOWED_NETS:-10.0.0.0/8 172.16.0.0/12 192.168.0.0/16}
HOSTNAME_VISIBLE=${MDWEB_PROXY_FQDN:-mdweb-proxy}

DNS_IP=$(resolve "${MDWEB_DNS_HOST:-dns}")
AV_IP=$(resolve "${MDWEB_AV_HOST:-icap-av}")
FILTER_IP=""
if is_true "${MDWEB_FILTER_ENABLED:-false}"; then FILTER_IP=$(resolve "${MDWEB_FILTER_HOST:-filter}"); fi

if is_true "${MDWEB_AV_FAIL_OPEN:-true}"; then AV_BYPASS=on; else AV_BYPASS=off; fi

cat <<EOF
# =====================================================================
#  GENERAT AUTOMAT de mdweb. Nu edita manual: modificările se pierd.
#  Sursa: services/squid/gen-squid-conf.sh + /etc/mdweb/squid/*.txt
# =====================================================================

workers $WORKERS
cache_effective_user proxy
pid_filename /run/squid/squid.pid
visible_hostname $HOSTNAME_VISIBLE
error_directory /etc/squid/mdweb-errors
coredump_dir /var/spool/squid
EOF

if [ -n "$DNS_IP" ]; then
  echo "dns_nameservers $DNS_IP"
else
  echo "# ATENȚIE: serviciul DNS nu a fost găsit; se folosește resolverul containerului"
fi

cat <<EOF

# --- Confidențialitate ------------------------------------------------
forwarded_for delete
via off

# --- ACL-uri ----------------------------------------------------------
acl localnet src $ALLOWED_NETS
acl SSL_ports port 443
acl Safe_ports port 80 21 443 70 210 280 488 591 777 1025-65535
acl CONNECT method CONNECT
acl step1 at_step SslBump1
acl mdweb_blocked dstdomain "$(policy_file blocked_domains.txt)"
acl mdweb_nobump ssl::server_name "$(policy_file nobump_domains.txt)"

# --- Reguli de acces ----------------------------------------------------
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localhost manager
http_access deny manager
http_access deny mdweb_blocked
deny_info ERR_MDWEB_BLOCKED mdweb_blocked
http_access allow localnet
http_access allow localhost
http_access deny all

# --- Port și inspecție HTTPS ---------------------------------------------
http_port 3128 ssl-bump tls-cert=/var/lib/mdweb/ssl/private/ca.pem generate-host-certificates=on dynamic_cert_mem_cache_size=8MB
sslcrtd_program /usr/lib/squid/security_file_certgen -s /var/lib/mdweb/ssl/certdb -M ${CERT_CACHE}MB
sslcrtd_children $((WORKERS * 8)) startup=$WORKERS idle=$WORKERS
tls_outgoing_options cafile=/etc/ssl/certs/ca-certificates.crt

ssl_bump peek step1
ssl_bump splice mdweb_nobump
EOF

if is_true "${MDWEB_SSL_BUMP:-true}"; then
  echo "ssl_bump bump all"
else
  echo "# MDWEB_SSL_BUMP=false: HTTPS nu este decriptat (filtrare doar după nume de domeniu)"
  echo "ssl_bump splice all"
fi

cat <<EOF

# --- Cache ------------------------------------------------------------
cache_mem $CACHE_MEM MB
maximum_object_size_in_memory 1 MB
maximum_object_size 256 MB
EOF
if [ "$DISK_CACHE" -gt 0 ] 2>/dev/null; then
  echo "cache_dir rock /var/spool/squid $DISK_CACHE"
else
  echo "# fără cache pe disc (SQUID_DISK_CACHE_MB=0)"
fi

cat <<EOF

refresh_pattern ^ftp:             1440  20%  10080
refresh_pattern -i (/cgi-bin/|\?)  0     0%   0
refresh_pattern .                  0     20%  4320

# --- ICAP -------------------------------------------------------------
icap_enable on
icap_send_client_ip on
icap_send_client_username on
icap_client_username_header X-Authenticated-User
icap_preview_enable on
icap_preview_size 1024
EOF

# Lanțurile ICAP, în ordine: filtru de conținut -> antivirus -> antivirus extern
REQ_CHAIN=""
RESP_CHAIN=""

if [ -n "$FILTER_IP" ]; then
  echo "icap_service mdweb_filter_req reqmod_precache bypass=off icap://$FILTER_IP:1344/reqmod"
  echo "icap_service mdweb_filter_resp respmod_precache bypass=off icap://$FILTER_IP:1344/respmod"
  REQ_CHAIN="mdweb_filter_req"
  RESP_CHAIN="mdweb_filter_resp"
fi

if [ -n "$AV_IP" ]; then
  echo "icap_service mdweb_av respmod_precache bypass=$AV_BYPASS icap://$AV_IP:1344/squidclamav"
  RESP_CHAIN="$RESP_CHAIN mdweb_av"
else
  echo "# ATENȚIE: serviciul antivirus (icap-av) nu a fost găsit"
fi

if [ -n "${MDWEB_ICAP_EXTRA_REQMOD:-}" ]; then
  echo "icap_service mdweb_extra_req reqmod_precache bypass=$AV_BYPASS $MDWEB_ICAP_EXTRA_REQMOD"
  REQ_CHAIN="$REQ_CHAIN mdweb_extra_req"
fi
if [ -n "${MDWEB_ICAP_EXTRA_RESPMOD:-}" ]; then
  echo "icap_service mdweb_extra_resp respmod_precache bypass=$AV_BYPASS $MDWEB_ICAP_EXTRA_RESPMOD"
  RESP_CHAIN="$RESP_CHAIN mdweb_extra_resp"
fi

emit_chain() { # $1 = nume lanț, $2 = servicii
  set -- "$1" $2
  name=$1; shift
  [ $# -eq 0 ] && return 0
  if [ $# -eq 1 ]; then
    echo "adaptation_access $1 allow all"
  else
    echo "adaptation_service_chain $name $*"
    echo "adaptation_access $name allow all"
  fi
}
emit_chain mdweb_req_chain "$REQ_CHAIN"
emit_chain mdweb_resp_chain "$RESP_CHAIN"

cat <<EOF

# --- Loguri -----------------------------------------------------------
access_log daemon:/var/log/mdweb/squid/access.log squid
cache_log /var/log/mdweb/squid/cache.log
cache_store_log none
logfile_rotate 7
EOF
