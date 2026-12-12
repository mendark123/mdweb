# mdweb-gateway: transparent gateway mode (nftables on the host)
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nftables iptables iproute2 procps tzdata \
 && rm -rf /var/lib/apt/lists/*
COPY gen-rules.sh entrypoint.sh /opt/mdweb/
RUN chmod 0755 /opt/mdweb/*.sh
ENTRYPOINT ["/opt/mdweb/entrypoint.sh"]
