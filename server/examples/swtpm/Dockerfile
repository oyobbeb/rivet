FROM debian:bookworm-slim
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        swtpm tpm2-tools libtss2-tcti-swtpm0 openssl \
    && rm -rf /var/lib/apt/lists/*
COPY quote.sh /quote.sh
USER 65534:65534
ENTRYPOINT ["/bin/sh", "/quote.sh"]
