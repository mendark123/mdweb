# mdweb-squid: Squid cu OpenSSL (SSL-Bump), configurat din variabile de mediu
FROM debian:trixie-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      squid-openssl openssl ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*

# Paginile de eroare: copiem șabloanele standard și adăugăm pagina de blocare mdweb.
# (error_directory cere ca toate paginile ERR_* să fie în același director.)
RUN set -e; mkdir -p /etc/squid/mdweb-errors; \
    src=""; for d in /usr/share/squid/errors/templates /usr/share/squid/errors/en /usr/share/squid/errors/English; do \
      if [ -d "$d" ]; then src="$d"; break; fi; done; \
    [ -n "$src" ] || { echo "Nu găsesc șabloanele de erori Squid"; exit 1; }; \
    cp -a "$src"/. /etc/squid/mdweb-errors/
COPY errors/ /etc/squid/mdweb-errors/
COPY defaults/ /opt/mdweb/defaults/
COPY gen-squid-conf.sh entrypoint.sh /opt/mdweb/
RUN chmod 0755 /opt/mdweb/*.sh

EXPOSE 3128
ENTRYPOINT ["/opt/mdweb/entrypoint.sh"]
