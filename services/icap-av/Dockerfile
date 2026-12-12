# mdweb-icap-av: c-icap + SquidClamav (ICAP antivirus, connected to clamd)

# ---- build: compile SquidClamav against Debian's c-icap -----------------------
# (the c-icap headers include OpenSSL and zlib headers, hence libssl-dev and zlib1g-dev)
FROM debian:trixie-slim AS build
ARG SQUIDCLAMAV_VERSION=7.5
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential autoconf automake libtool pkg-config curl ca-certificates \
      c-icap libicapapi-dev libssl-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# The tag may be "v7.5" or "7.5": try both.
RUN set -e; ok=""; \
    for t in "v${SQUIDCLAMAV_VERSION}" "${SQUIDCLAMAV_VERSION}"; do \
      if curl -fsSL "https://github.com/darold/squidclamav/archive/refs/tags/${t}.tar.gz" -o src.tgz; then ok=1; break; fi; \
    done; \
    [ -n "$ok" ] || { echo "Cannot download SquidClamav ${SQUIDCLAMAV_VERSION}"; exit 1; }; \
    tar xzf src.tgz --strip-components=1; \
    [ -x ./configure ] || autoreconf -fi; \
    ./configure; make -j"$(nproc)"; make install; \
    mkdir -p /out/services /out/templates; \
    so=$(find / -xdev -name squidclamav.so -path '*c_icap*' 2>/dev/null | head -1); \
    [ -n "$so" ] || so=$(find / -xdev -name squidclamav.so 2>/dev/null | head -1); \
    cp "$so" /out/services/; \
    tpl=$(find / -xdev -type d -name squidclamav -path '*templates*' 2>/dev/null | head -1); \
    [ -z "$tpl" ] || cp -a "$tpl" /out/templates/; \
    conf=$(find / -xdev -name squidclamav.conf -not -path '/src/*' 2>/dev/null | head -1); \
    echo "${conf:-/etc/c-icap/squidclamav.conf}" > /out/squidclamav-conf-path; \
    echo "SquidClamav: $so | template: ${tpl:-missing} | conf: $(cat /out/squidclamav-conf-path)"

# ---- runtime ---------------------------------------------------------------
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends c-icap tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && (getent group icap || groupadd -r icap) \
 && (getent passwd icap || useradd -r -g icap -d /nonexistent -s /usr/sbin/nologin icap)
COPY --from=build /out/ /opt/mdweb/
# mdweb "threat detected" page (variables: %huo = URL, %mn = threat name)
COPY templates/MALWARE_FOUND /opt/mdweb/templates/squidclamav/en/MALWARE_FOUND
COPY entrypoint.sh /opt/mdweb/entrypoint.sh
RUN chmod 0755 /opt/mdweb/entrypoint.sh
EXPOSE 1344
ENTRYPOINT ["/opt/mdweb/entrypoint.sh"]
