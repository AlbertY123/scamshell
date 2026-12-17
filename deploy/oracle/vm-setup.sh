#!/usr/bin/env bash
# Prepares an Ubuntu 24.04 VM for ScamShell: Docker Engine, NVIDIA OpenShell, OpenClaw.
# Runs without questions and never asks for keys. Safe to run again.
#   bash ~/scamshell/deploy/oracle/vm-setup.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
B=$'\033[1m'; G=$'\033[32m'; N=$'\033[0m'
step() { printf '\n%s▶ %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }

step "System packages"
sudo apt-get update -q >/dev/null
sudo apt-get install -yq git python3 curl ca-certificates jq >/dev/null
ok "git, python3, curl, jq"

step "Docker Engine (Docker's official script)"
if ! command -v docker >/dev/null; then curl -fsSL https://get.docker.com | sudo sh >/dev/null; fi
sudo usermod -aG docker "$USER"
sudo loginctl enable-linger "$USER"   # user services keep running after you log out
ok "$(sudo docker --version)"

step "NVIDIA OpenShell (NVIDIA's official installer)"
if ! command -v openshell >/dev/null; then
  # The installer takes the newest release, which needs a .deb for this machine. Some releases
  # shipped without one, so use the newest that has it, or the last one ScamShell tested.
  arch="$(dpkg --print-architecture)"
  ver="${SCAMSHELL_OPENSHELL_VERSION:-}"
  if [ -z "$ver" ]; then
    latest="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/ai-openshell/openshell/releases/latest | sed 's#.*/tag/##' || true)"
    if [ -n "$latest" ] && curl -fsSL "https://github.com/ai-openshell/openshell/releases/download/$latest/openshell-checksums-sha256.txt" \
         | grep -E "openshell[-_].*[-_]${arch}\.deb" >/dev/null; then ver="$latest"; else ver="v0.1.12"; fi
  fi
  curl -LsSf https://raw.githubusercontent.com/ai-openshell/openshell/main/install.sh -o /tmp/openshell-install.sh
  sg docker -c "OPENSHELL_VERSION=$ver sh /tmp/openshell-install.sh"
fi
export PATH="$HOME/.local/bin:/usr/local/bin:$PATH"
ok "$(openshell --version 2>/dev/null | head -1)"
openshell status >/dev/null 2>&1 && ok "OpenShell gateway answering" || echo "  ! OpenShell gateway not answering yet: systemctl --user status openshell-gateway"

step "OpenClaw (official installer, setup questions skipped)"
if ! command -v openclaw >/dev/null && [ ! -x "$HOME/.openclaw/bin/openclaw" ]; then
  curl -fsSL --proto '=https' --tlsv1.2 https://openclaw.ai/install.sh | bash -s -- --no-onboard --no-prompt
fi
export PATH="$HOME/.openclaw/bin:$HOME/.local/bin:$HOME/.npm-global/bin:$PATH"
command -v openclaw >/dev/null && ok "OpenClaw $(openclaw --version 2>/dev/null | head -1)" || echo "  ! OpenClaw installed but not on PATH yet; log out and back in."

grep -q 'scamshell-path' "$HOME/.bashrc" 2>/dev/null || \
  echo 'export PATH="$HOME/.openclaw/bin:$HOME/.local/bin:$HOME/.npm-global/bin:$PATH"  # scamshell-path' >> "$HOME/.bashrc"
chmod +x "$HOME/scamshell/scamshell" 2>/dev/null || true
ok "Done. Log out and back in once so the docker group applies."
