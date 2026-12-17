#!/usr/bin/env bash
# One-command ScamShell server on Oracle Cloud's Always Free tier.
#
# Run this in Oracle Cloud Shell (console → Developer tools → Cloud Shell), from the
# folder where you unpacked ScamShell:
#
#     bash deploy/oracle/cloudshell-deploy.sh
#
# It creates, or reuses if they already exist:
#   - a network (VCN, public subnet, internet gateway) that allows only SSH in
#   - one Ampere A1 VM (VM.Standard.A1.Flex, 2 OCPUs, 12 GB, Ubuntu 24.04) in your
#     home region, which is inside Oracle's Always Free limits
#   - an SSH key kept in Cloud Shell (~/.ssh/scamshell_rsa), so you can get back
#     in from the Oracle console at any time with:  ssh scamshell
# Then it copies ScamShell to the VM and installs Docker, NVIDIA OpenShell and OpenClaw
# there. It never asks for or stores your model key or Telegram token: you enter those
# yourself on the VM with ./scamshell setup.
#
# Settings (optional): SCAMSHELL_VM_NAME (default scamshell), SCAMSHELL_OCPUS (2),
# SCAMSHELL_MEM_GB (12), SCAMSHELL_RETRY_MINUTES (0: keep retrying when Oracle has no
# free Arm capacity, for this many minutes), OCI_COMPARTMENT (default: your root compartment).
set -euo pipefail

NAME="${SCAMSHELL_VM_NAME:-scamshell}"
OCPUS="${SCAMSHELL_OCPUS:-2}"
MEM="${SCAMSHELL_MEM_GB:-12}"
RETRY_MIN="${SCAMSHELL_RETRY_MINUTES:-0}"
SHAPE=VM.Standard.A1.Flex
TENANCY="${OCI_TENANCY:-}"
[ -n "$TENANCY" ] || { echo "Run this in Oracle Cloud Shell (OCI_TENANCY isn't set)." >&2; exit 1; }
COMP="${OCI_COMPARTMENT:-$TENANCY}"
KEY="$HOME/.ssh/scamshell_rsa"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"

B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; N=$'\033[0m'
step() { printf '\n%s▶ %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }
note() { printf '  %s\n' "$*"; }
val()  { local v; v="$("$@" 2>/dev/null || true)"; [ "$v" = null ] && v=""; printf '%s' "$v"; }

if [ "$OCPUS" -gt 2 ] || [ "$MEM" -gt 12 ]; then
  echo "Always Free covers at most 2 OCPUs and 12 GB of Ampere A1 in total. Lower SCAMSHELL_OCPUS or SCAMSHELL_MEM_GB." >&2; exit 1
fi

step "SSH key (kept in Cloud Shell)"
mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
[ -f "$KEY" ] || ssh-keygen -q -t rsa -b 4096 -N "" -C "scamshell-cloudshell" -f "$KEY"
ok "$KEY"

step "Network (only SSH allowed in)"
VCN="$(val oci network vcn list -c "$COMP" --display-name "$NAME-vcn" --lifecycle-state AVAILABLE --query 'data[0].id' --raw-output)"
if [ -z "$VCN" ]; then
  VCN="$(oci network vcn create -c "$COMP" --display-name "$NAME-vcn" --cidr-blocks '["10.0.0.0/16"]' \
        --dns-label scamshell --wait-for-state AVAILABLE --query data.id --raw-output)"
fi
ok "VCN $NAME-vcn"
IGW="$(val oci network internet-gateway list -c "$COMP" --vcn-id "$VCN" --display-name "$NAME-igw" --query 'data[0].id' --raw-output)"
if [ -z "$IGW" ]; then
  IGW="$(oci network internet-gateway create -c "$COMP" --vcn-id "$VCN" --display-name "$NAME-igw" \
        --is-enabled true --wait-for-state AVAILABLE --query data.id --raw-output)"
fi
RT="$(oci network vcn get --vcn-id "$VCN" --query 'data."default-route-table-id"' --raw-output)"
oci network route-table update --rt-id "$RT" --force \
  --route-rules "[{\"destination\":\"0.0.0.0/0\",\"destinationType\":\"CIDR_BLOCK\",\"networkEntityId\":\"$IGW\"}]" >/dev/null
ok "Internet gateway and route"
SUBNET="$(val oci network subnet list -c "$COMP" --vcn-id "$VCN" --display-name "$NAME-subnet" --query 'data[0].id' --raw-output)"
if [ -z "$SUBNET" ]; then
  SUBNET="$(oci network subnet create -c "$COMP" --vcn-id "$VCN" --display-name "$NAME-subnet" \
           --cidr-block 10.0.0.0/24 --dns-label pub --wait-for-state AVAILABLE --query data.id --raw-output)"
fi
ok "Public subnet (default security list: SSH and ping in, everything out)"

step "Ampere A1 VM ($OCPUS OCPUs, $MEM GB, Ubuntu 24.04)"
INST="$(val oci compute instance list -c "$COMP" --display-name "$NAME" --lifecycle-state RUNNING --query 'data[0].id' --raw-output)"
if [ -z "$INST" ]; then
  IMG="$(oci compute image list -c "$COMP" --operating-system "Canonical Ubuntu" --operating-system-version "24.04" \
        --shape "$SHAPE" --sort-by TIMECREATED --sort-order DESC --all \
        --query 'data[?!contains("display-name", `Minimal`)] | [0].id' --raw-output)"
  [ -n "$IMG" ] && [ "$IMG" != null ] || { echo "Couldn't find an Ubuntu 24.04 Arm image." >&2; exit 1; }
  ADS="$(oci iam availability-domain list -c "$TENANCY" --query 'data[].name' --raw-output | jq -r '.[]')"
  DEADLINE=$(( $(date +%s) + RETRY_MIN * 60 ))
  while :; do
  for AD in $ADS; do
    note "Trying $AD…"
    if out="$(oci compute instance launch -c "$COMP" --availability-domain "$AD" --display-name "$NAME" \
          --shape "$SHAPE" --shape-config "{\"ocpus\":$OCPUS,\"memoryInGBs\":$MEM}" \
          --image-id "$IMG" --subnet-id "$SUBNET" --assign-public-ip true \
          --ssh-authorized-keys-file "$KEY.pub" --boot-volume-size-in-gbs 50 \
          --wait-for-state RUNNING --max-wait-seconds 1200 --query data.id --raw-output 2>&1)"; then
      INST="$(printf '%s\n' "$out" | grep -o 'ocid1\.instance[^" ]*' | tail -1)"; break
    else
      printf '%s\n' "$out" | grep -qi "capacity" && { note "No free Arm capacity in $AD right now."; continue; }
      printf '%s\n' "$out" | grep -q "TooManyRequests" && { note "Oracle asked us to slow down; waiting before the next try."; sleep 120; continue; }
      printf '%s\n' "$out" >&2; exit 1
    fi
  done
  [ -n "$INST" ] && break
  [ "$(date +%s)" -lt "$DEADLINE" ] || break
  note "Trying again in 3 minutes (until $(date -d @"$DEADLINE" +%H:%M))…"; sleep 180
  done
  [ -n "$INST" ] || { echo "Oracle has no free Arm capacity in your region right now. Run this again later (it picks up where it stopped), or keep retrying with SCAMSHELL_RETRY_MINUTES=120." >&2; exit 1; }
fi
IP="$(oci compute instance list-vnics --instance-id "$INST" --query 'data[0]."public-ip"' --raw-output)"
ok "VM $NAME running at $IP"

touch "$HOME/.ssh/config"; chmod 600 "$HOME/.ssh/config"
sed -i "/^# scamshell-begin/,/^# scamshell-end/d" "$HOME/.ssh/config"
cat >> "$HOME/.ssh/config" <<CFG
# scamshell-begin
Host $NAME
  HostName $IP
  User ubuntu
  IdentityFile $KEY
  StrictHostKeyChecking accept-new
  ServerAliveInterval 30
# scamshell-end
CFG
ok "Added 'ssh $NAME' to Cloud Shell"

step "Waiting for SSH"
for i in $(seq 1 60); do ssh -o ConnectTimeout=5 -o BatchMode=yes "$NAME" true 2>/dev/null && break; sleep 5; done
ssh -o BatchMode=yes "$NAME" true || { echo "The VM isn't answering on SSH yet. Run this script again in a minute." >&2; exit 1; }
ok "Connected"

step "Copying ScamShell to the VM"
tar czf - -C "$REPO" --exclude=.git --exclude='__pycache__' . | ssh "$NAME" 'mkdir -p ~/scamshell && tar xzf - -C ~/scamshell'
ok "~/scamshell on the VM"

step "Installing Docker, NVIDIA OpenShell and OpenClaw on the VM"
ssh -t "$NAME" 'bash ~/scamshell/deploy/oracle/vm-setup.sh'

printf '\n%s%sThe server is ready for your keys.%s\n' "$B" "$G" "$N"
cat <<MSG
  Get in any time: open Cloud Shell in the Oracle console and type   ssh $NAME
  Then finish setup there (it asks for your model key and Telegram bot token):
      cd ~/scamshell && ./scamshell setup
  Check it:   ./scamshell doctor        Security demo:   ./scamshell demo
MSG
