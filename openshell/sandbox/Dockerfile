# ScamShell's sandbox image. `./scamshell setup` and `./scamshell update` build it on your own
# computer as scamshell-sandbox:<hash> (scripts/image_tag.py), so OpenShell never has to pull
# anything from a registry, and a changed checker always gets a fresh image.
#
# Build it through ScamShell, not straight from this folder: scripts/image_tag.py stages the
# checker scripts and playbooks next to this file first.
#
# It follows OpenClaw's own sandbox image (scripts/docker/sandbox/Dockerfile): the same pinned
# Debian base and the same small set of tools, plus the two folders OpenShell's OpenClaw
# backend expects: /sandbox (the scratch workspace) and /agent (the agent's files, read-only).
FROM debian:trixie-slim@sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates curl git jq python3 ripgrep python3-pil python3-zxing-cpp qrencode \
 && rm -rf /var/lib/apt/lists/*

# The checker, Inbox Guard's sweep and the playbooks, owned by root under /usr, which OpenShell's
# policy keeps read-only. The skills run these copies, so a command inside the sandbox can't
# rewrite the checker it calls. Compiled now, so Python never tries to write a cache there.
COPY skills/ /usr/local/lib/scamshell/skills/
RUN chmod -R a+rX,go-w /usr/local/lib/scamshell \
 && python3 -m compileall -q /usr/local/lib/scamshell \
 && python3 /usr/local/lib/scamshell/skills/scam-check/scripts/check.py --help >/dev/null

RUN useradd --create-home --shell /bin/bash sandbox \
 && mkdir -p /sandbox /agent \
 && chown sandbox:sandbox /sandbox /agent

USER sandbox
WORKDIR /sandbox
CMD ["sleep", "infinity"]
