FROM alpine:3.25.0 AS build
ARG TARGETARCH
RUN apk add --no-cache ca-certificates wget tar openssl && mkdir -p /out
WORKDIR /build
RUN set -eux; GO_VERSION=1.27.5; case "${TARGETARCH}" in amd64) GO_ARCH=amd64; GO_SHA=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91;; arm64) GO_ARCH=arm64; GO_SHA=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb;; *) echo "Unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1;; esac; wget -q "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz" -O /tmp/go.tar.gz; echo "${GO_SHA}  /tmp/go.tar.gz" | sha256sum -c -; tar -C /usr/local -xzf /tmp/go.tar.gz; rm /tmp/go.tar.gz
ENV PATH=/usr/local/go/bin:$PATH CGO_ENABLED=0
RUN set -eux; DNSCRYPT_VERSION=2.1.20; DNSCRYPT_SHA256=2e6adb32e0f91cb755f1d2c060cddcc80ffca6a181bf03c90df22bbade121607; wget -q "https://github.com/DNSCrypt/dnscrypt-proxy/archive/refs/tags/${DNSCRYPT_VERSION}.tar.gz" -O /tmp/dnscrypt.tar.gz; echo "${DNSCRYPT_SHA256}  /tmp/dnscrypt.tar.gz" | sha256sum -c -; mkdir -p /build/dnscrypt; tar -xzf /tmp/dnscrypt.tar.gz -C /build/dnscrypt --strip-components=1; rm /tmp/dnscrypt.tar.gz; cd /build/dnscrypt; go build -mod=vendor -trimpath -ldflags='-s -w' -o /out/dnscrypt-proxy ./dnscrypt-proxy; /out/dnscrypt-proxy -version
# Write the key and certificate to separate files, then concatenate them. Pointing
# -keyout and -out at one path depends on OpenSSL's shared-file behaviour, which
# this image does not rely on.
RUN set -eux; openssl req -x509 -nodes -newkey rsa:2048 -days 5000 -sha256 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout /tmp/localhost.key -out /tmp/localhost.crt; cat /tmp/localhost.key /tmp/localhost.crt > /out/localhost.pem; rm /tmp/localhost.key /tmp/localhost.crt
COPY main.go main_test.go go.mod /build/gateway/
RUN set -eux; cd /build/gateway; go test ./...; go vet ./...; go build -trimpath -ldflags='-s -w' -o /out/doh-gateway .
FROM alpine:3.25.0 AS runtime
RUN apk add --no-cache ca-certificates tini && addgroup -S doh && adduser -S -D -H -G doh doh
COPY --from=build --chmod=0755 /out/dnscrypt-proxy /usr/local/bin/dnscrypt-proxy
COPY --from=build --chmod=0755 /out/doh-gateway /usr/local/bin/doh-gateway
COPY --from=build --chown=doh:doh --chmod=0600 /out/localhost.pem /etc/localhost.pem
COPY dnscrypt-proxy.toml /etc/dnscrypt-proxy.toml
COPY --chmod=0755 entrypoint.sh /entrypoint.sh
# Only the values the platform reads or that differ from the gateway's built-in
# defaults are set here. The remaining defaults (DOH_PATH, RATE_LIMIT, etc.) come
# from main.go, so they cannot drift from the code.
ENV GOMAXPROCS=1 GOMEMLIMIT=160MiB PORT=8080
EXPOSE 8080
USER doh
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 CMD ["/usr/local/bin/doh-gateway", "-healthcheck"]
ENTRYPOINT ["/sbin/tini", "--", "/entrypoint.sh"]
