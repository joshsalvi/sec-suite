# sec-suite installer: sets up the sec-suite Compose Manager stack on Unraid,
# then serves a small status page (links, CA certificate, install log).
FROM alpine:3.22

RUN apk add --no-cache bash coreutils gawk sed grep tar gzip findutils \
      iproute2 openssl ca-certificates curl tzdata \
      docker-cli docker-cli-compose busybox-extras python3

COPY docker-compose.yml .env.example VERSION /opt/sec-suite/
COPY config/  /opt/sec-suite/config/
COPY scripts/ /opt/sec-suite/scripts/
COPY docs/    /opt/sec-suite/docs/
COPY installer/entrypoint.sh /entrypoint.sh
COPY installer/settings_app.py /opt/sec-suite/installer/settings_app.py
RUN chmod +x /entrypoint.sh /opt/sec-suite/scripts/*.sh

ARG VERSION=dev
LABEL org.opencontainers.image.title="sec-suite installer" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/joshsalvi/sec-suite" \
      org.opencontainers.image.licenses="MIT"

EXPOSE 8471 8472
ENTRYPOINT ["/entrypoint.sh"]
