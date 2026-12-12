# mdweb-squid: Squid with OpenSSL (SSL-Bump), configured from environment variables
FROM debian:trixie-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      squid-openssl openssl ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*

# Error pages: copy the standard templates and add the mdweb block page
# (error_directory requires all ERR_* pages to be in the same directory).
RUN set -e; mkdir -p /etc/squid/mdweb-errors; \
    src=""; for d in /usr/share/squid/errors/templates /usr/share/squid/errors/en /usr/share/squid/errors/English; do \
      if [ -d "$d" ]; then src="$d"; break; fi; done; \
    [ -n "$src" ] || { echo "Squid error templates not found"; exit 1; }; \
    cp -a "$src"/. /etc/squid/mdweb-errors/
COPY errors/ /etc/squid/mdweb-errors/
COPY defaults/ /opt/mdweb/defaults/
COPY gen-squid-conf.sh entrypoint.sh /opt/mdweb/
RUN chmod 0755 /opt/mdweb/*.sh

EXPOSE 3128
ENTRYPOINT ["/opt/mdweb/entrypoint.sh"]
