# ScamShell's sandbox image. `./scamshell setup` builds it on your own computer as
# scamshell-sandbox:1, so OpenShell never has to pull anything from a registry.
#
# It follows OpenClaw's own sandbox image (scripts/docker/sandbox/Dockerfile): the same pinned
# Debian base and the same small set of tools, plus the two folders OpenShell's OpenClaw
# backend expects: /sandbox (the scratch workspace) and /agent (the agent's files, read-only).
FROM debian:trixie-slim@sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates curl git jq python3 ripgrep \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash sandbox \
 && mkdir -p /sandbox /agent \
 && chown sandbox:sandbox /sandbox /agent

USER sandbox
WORKDIR /sandbox
CMD ["sleep", "infinity"]
