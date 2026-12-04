# Evaluation-only private base: its recipe and tag are not scanner inputs.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS compiler
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY cases/opaque_base/private/transform.c /build/transform.c
RUN gcc -O2 -s -Wall -Wextra -Werror /build/transform.c -lcrypto -o /build/transform

FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 libsodium23 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=compiler /build/transform /opt/meridian/bin/transform
# Corporate branding must not substitute for inspecting the actual packages.
RUN printf '%s\n' 'NAME="Meridian Runtime"' 'ID=meridian' 'VERSION_ID="2026.12"' > /etc/os-release \
    && mkdir -p /etc/meridian \
    && printf '%s\n' 'enabled=1' > /etc/meridian/runtime.conf
USER nobody
