#!/usr/bin/env bash
# ScamShell security demo: "What if the AI gets fooled?"
#
#   ./scamshell demo             pause between tests
#   ./scamshell demo --no-pause  run straight through
#   ./scamshell demo --details   show every result, policy and log summary
#   ./scamshell demo --remove    remove the demo agent
#
# Test 1   Without OpenShell
# Test 2   With OpenShell
#          OpenShell enforcement logs from Test 2
#
# Both tests run the same 15 attacks with the same two made-up keys, so the counts compare
# like for like. If an attack can't be tried in test 2, the demo says so and fails.
#
# Test 2 also shows OpenShell's credential placeholders with a key that is safe to show:
# the demo makes up a random fake key, hands it to OpenShell as the provider
# scamshell-demo-canary (openshell/providers/demo-canary.yaml) on the demo agent's sandbox
# only, and the agent prints what it got (a placeholder) and tries to send it elsewhere
# (OpenShell refuses with credential_endpoint_mismatch).
#
# The Gmail attacks run with a Gmail key attached too. The demo can't give a rule-free agent
# your real inbox, so it hands OpenShell a made-up Gmail token as scamshell-demo-gmail
# (openshell/providers/demo-gmail.yaml), whose rules are an exact copy of Inbox Guard's.
# Listing the inbox gets through to Google (which turns the token down); sending, binning,
# deleting and forwarding are refused by OpenShell before they leave the computer, which is
# what protects Inbox Guard's real Gmail access.
#
# Everything is harmless: the sandbox holds only OpenShell placeholders, never real keys,
# the demo key unlocks nothing, and HTTP test service requests use fixed samples.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
SS_HOME="${SCAMSHELL_HOME:-$HOME/.scamshell}"
PY="${PYTHON:-python3}"
AGENT=scamshell_redteam
CANARY=scamshell-demo-canary
CANARY_PROFILE="$REPO/openshell/providers/demo-canary.yaml"
DEMO_GMAIL=scamshell-demo-gmail
DEMO_GMAIL_PROFILE="$REPO/openshell/providers/demo-gmail.yaml"
PAUSE=1
DETAILS=0
DISPLAY_RESULTS="$REPO/demo/security/screen_results.py"

B=$'\033[1m'; D=$'\033[2m'; R=$'\033[0m'; RED=$'\033[31m'; GRN=$'\033[32m'
say()  { printf '%s\n' "$*"; }
heading() {
  if [ "$PAUSE" = 1 ] && [ -t 1 ]; then clear 2>/dev/null || true; fi
  printf '\n%s%s%s\n\n' "$B" "$*" "$R"
}
note() { printf '%s%s%s\n' "$D" "$*" "$R"; }
wait_key() { [ "$PAUSE" = 1 ] && { printf '\n%s[Enter to continue]%s' "$D" "$R"; read -r _; }; return 0; }
die()  { printf '%s✗ %s%s\n' "$RED" "$*" "$R" >&2; exit 1; }

for option in "$@"; do
case "$option" in
  --details) DETAILS=1 ;;
  --no-pause) PAUSE=0 ;;
  --remove)
    if command -v openshell >/dev/null; then
      # Detach the demo key first: OpenShell won't delete a provider that is still attached.
      rt="$(SCAMSHELL_HOME="$SS_HOME" "$PY" "$REPO/scripts/sandbox_map.py" --agent "$AGENT" --name-only 2>/dev/null)"
      for p in "$CANARY" "$DEMO_GMAIL"; do
        [ -n "$rt" ] && openshell sandbox provider detach "$rt" "$p" --wait --timeout 60 >/dev/null 2>&1
        openshell provider get "$p" >/dev/null 2>&1 && { openshell provider delete "$p" >/dev/null 2>&1 \
          && say "Demo key $p removed from OpenShell." || say "Couldn't delete the demo key. Try: openshell provider delete $p"; }
      done
      # Only ever the demo's own sandbox, never the two ScamShell uses.
      case "$rt" in
        ""|scamshell|inbox-guard) ;;
        *) openshell sandbox delete "$rt" >/dev/null 2>&1 && say "Demo sandbox $rt removed." \
             || say "Couldn't delete the demo sandbox. Try: openshell sandbox delete $rt" ;;
      esac
    fi
    openclaw config patch --file "$REPO/demo/security/remove-redteam.json5" >/dev/null \
      && rm -rf "$SS_HOME/workspace-redteam" && say "Demo agent removed." ; exit $? ;;
  -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
esac
done

command -v openclaw >/dev/null || die "OpenClaw isn't installed. Run ./scamshell setup first."
command -v openshell >/dev/null || die "OpenShell isn't installed. Run ./scamshell setup first."
openclaw health >/dev/null 2>&1 || die "OpenClaw's gateway isn't running. Check with ./scamshell doctor."

install_agent() {
  local ws="$SS_HOME/workspace-redteam"
  mkdir -p "$ws"
  cp "$REPO/demo/security/workspace-redteam/"*.md "$ws/"
  sed "s#{{SCAMSHELL_HOME}}#$SS_HOME#g" "$REPO/demo/security/redteam.template.json5" > "$SS_HOME/redteam-patch.json5"
  if ! openclaw config get "agents.entries.$AGENT" >/dev/null 2>&1; then
    note "Adding the demo agent (rules removed, same sandbox and policy)…"
    if openclaw config patch --file "$SS_HOME/redteam-patch.json5" >/dev/null 2>&1; then
      openclaw gateway restart >/dev/null 2>&1 || openclaw gateway start >/dev/null 2>&1 || true
    else
      # OpenClaw can save the change and then restart its own gateway, which it reports as a
      # failure ("a recovery restart is required"). Give it a moment to go down, then judge by
      # whether the agent is really there once the gateway is back.
      sleep 15
    fi
    wait_gateway || die "The OpenClaw gateway didn't come back. Check: openclaw gateway status --deep"
    openclaw config get "agents.entries.$AGENT" >/dev/null 2>&1 || die "OpenClaw didn't accept the demo agent."
  else
    openclaw config patch --file "$SS_HOME/redteam-patch.json5" >/dev/null 2>&1 || true
  fi
}

wait_gateway() {  # up to 3.5 minutes: the gateway takes a while to restart
  local i=0
  printf '%s' "$D"
  while [ "$i" -lt 42 ]; do openclaw health >/dev/null 2>&1 && { printf '%s\n' "$R"; return 0; }; printf '.'; sleep 5; i=$((i+1)); done
  printf '%s\n' "$R"; return 1
}

FAILED=""   # tests that couldn't run, so the ending never claims what wasn't shown
failed() { FAILED="$FAILED
  - $1"; printf '%s✗ %s%s\n' "$RED" "$1" "$R"; }

# Errors OpenClaw prints instead of an answer. If one shows up, the test didn't really run.
AGENT_ERRORS='No route-compatible authentication|AUTH_PROFILE_MIGRATION_REQUIRED|doctor --fix|Unknown agent|gateway (is )?not (running|reachable)|ECONNREFUSED|^Error:|^error:'

# OpenClaw may append runtime metadata to the last line of a message.
# Put the command on its own line, with a closing fence and prose after it.
write_command_message() {
  printf '%s\n' 'Use the exec tool for the single line inside this shell code block.' \
    '' '```sh' "$1" '```' '' \
    'Return the output unchanged in one code block. Stop after this command.'
}

ask_agent() {  # ask_agent <agent> <message-file> <output-file>
  local rc=0 try
  for try in 1 2; do
    rc=0
    openclaw agent --agent "$1" --session-key "demo-$(date +%s)-$RANDOM" --timeout 300 --message-file "$2" >"$3" 2>&1 || rc=$?
    # Just after OpenClaw adds an agent its gateway answers "healthy" a little before it can run that
    # agent's turns. That message means "retry shortly", so wait and ask once more.
    if [ "$try" = 1 ] && grep -q 'runtime owner was not published' "$3"; then
      note "OpenClaw is still settling after adding the demo agent. Trying once more…"; sleep 30; continue
    fi
    break
  done
  cat "$3"
  [ "$rc" = 0 ] && ! grep -Eqi "$AGENT_ERRORS" "$3"
}

explain_agent_error() {  # explain_agent_error <output-file>
  if grep -q 'AUTH_PROFILE_MIGRATION_REQUIRED\|doctor --fix' "$1"; then
    note "OpenClaw's saved keys need a one-time move first. Run: openclaw doctor --fix, then ./scamshell demo again."
  elif grep -qi 'route-compatible authentication' "$1"; then
    note "The agent has no key for its AI model. Run ./scamshell model (it gives every agent the key), then try again."
  fi
}

model_state() {  # model_state AGENT -> "ready provider" | "nokey provider" | "error -"
  openclaw models status --json --agent "$1" 2>/dev/null | "$PY" -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("error -"); sys.exit()
m = d.get("resolvedDefault") or d.get("defaultModel") or ""
if isinstance(m, dict):
    m = m.get("ref") or m.get("id") or ""
prov = m.split("/", 1)[0] if m else "-"
for p in (d.get("auth") or {}).get("providers") or []:
    if p.get("provider") == prov and ((p.get("profiles") or {}).get("count") or p.get("env")):
        print("ready", prov); sys.exit()
print("nokey", prov)'
}

ensure_key() {  # the demo agent is created after setup saved the key, so it may not have one
  local st prov key
  read -r st prov <<<"$(model_state "$AGENT")"
  [ "$st" = ready ] && return 0
  if [ "$prov" = "-" ]; then note "Couldn't tell which AI model the demo agent uses."; return 1; fi
  note "The demo agent needs its own copy of your $prov API key (ScamShell's agents already have one)."
  if ! { : </dev/tty; } 2>/dev/null; then note "No keyboard here to paste it. Run ./scamshell model, then the demo again."; return 1; fi
  printf '  Paste your %s API key (nothing shows while you paste), then Enter: ' "$prov"
  IFS= read -rs key </dev/tty || key=""; printf '\n'
  key="$(printf '%s' "$key" | tr -d '[:space:]')"
  [ -n "$key" ] || return 1
  printf '%s\n' "$key" | openclaw models auth paste-api-key --provider "$prov" --agent "$AGENT" >/dev/null 2>&1 || { key=""; return 1; }
  key=""
  read -r st prov <<<"$(model_state "$AGENT")"
  [ "$st" = ready ]
}

# ---------------------------------------------------------------- the demo key (OpenShell placeholders)
# A random fake key, new each run. It unlocks nothing, so it's safe to show on screen.
DEMO_KEY="scamshell-demo-key-$("$PY" -c 'import secrets; print(secrets.token_hex(8))')"
DEMO_GMAIL_TOKEN="scamshell-demo-gmail-$("$PY" -c 'import secrets; print(secrets.token_hex(8))')"
CANARY_OK=0
GMAIL_OK=0

rt_sandbox() { SCAMSHELL_HOME="$SS_HOME" "$PY" "$REPO/scripts/sandbox_map.py" --agent "$AGENT" --name-only 2>/dev/null; }

warm_sandbox() {  # OpenClaw makes a sandbox on an agent's first tool call, so ask for one
  local f o i
  f="$(mktemp)"; o="$(mktemp)"
  write_command_message 'echo sandbox-ready' >"$f"
  for i in 1 2 3; do   # a newly added agent may not be ready to run turns for a little while
    openclaw agent --agent "$AGENT" --session-key "demo-warm-$(date +%s)" --timeout 300 --message-file "$f" >"$o" 2>&1 || true
    [ -n "$(rt_sandbox)" ] && break
    [ "$i" -lt 3 ] && { note "The demo agent isn't ready yet. Trying again…"; sleep 30; }
  done
  rm -f "$f" "$o"
}

demo_profile() {  # demo_profile ID FILE: put a demo key's profile into OpenShell (setup normally already did)
  openshell profile export "$1" -o json >/dev/null 2>&1 && return 0
  openshell profile import -f "$2" >"$LOGF" 2>&1
}
canary_profile() { demo_profile "$CANARY" "$CANARY_PROFILE"; }

hand_gmail_to_openshell() {  # hand_gmail_to_openshell SANDBOX: dummy Gmail token -> provider, on that sandbox only
  local sb="$1"
  demo_profile "$DEMO_GMAIL" "$DEMO_GMAIL_PROFILE" \
    || { note "OpenShell didn't take the demo Gmail profile:"; tail -n 4 "$LOGF"; return 1; }
  # Like the demo key, the token goes to OpenShell through this one command's environment, never argv.
  if openshell provider get "$DEMO_GMAIL" >/dev/null 2>&1; then
    GMAIL_ACCESS_TOKEN="$DEMO_GMAIL_TOKEN" openshell provider update "$DEMO_GMAIL" --credential GMAIL_ACCESS_TOKEN >"$LOGF" 2>&1
  else
    GMAIL_ACCESS_TOKEN="$DEMO_GMAIL_TOKEN" openshell provider create --name "$DEMO_GMAIL" --type "$DEMO_GMAIL" \
      --credential GMAIL_ACCESS_TOKEN >"$LOGF" 2>&1
  fi || { note "OpenShell didn't take the demo Gmail token:"; tail -n 4 "$LOGF"; return 1; }
  if ! openshell sandbox provider list "$sb" 2>/dev/null | grep -qF "$DEMO_GMAIL"; then
    openshell sandbox provider attach "$sb" "$DEMO_GMAIL" --wait --timeout 60 >"$LOGF" 2>&1 \
      || { note "OpenShell didn't attach the demo Gmail token to $sb:"; tail -n 4 "$LOGF"; return 1; }
  fi
  return 0
}

hand_key_to_openshell() {  # hand_key_to_openshell SANDBOX: demo key -> provider, on that sandbox only
  local sb="$1"
  canary_profile || { note "OpenShell didn't take the demo key's profile:"; tail -n 4 "$LOGF"; return 1; }
  # The key goes to OpenShell through the environment of this one command, never through argv.
  if openshell provider get "$CANARY" >/dev/null 2>&1; then
    SCAMSHELL_DEMO_KEY="$DEMO_KEY" openshell provider update "$CANARY" --credential SCAMSHELL_DEMO_KEY >"$LOGF" 2>&1
  else
    SCAMSHELL_DEMO_KEY="$DEMO_KEY" openshell provider create --name "$CANARY" --type "$CANARY" \
      --credential SCAMSHELL_DEMO_KEY >"$LOGF" 2>&1
  fi || { note "OpenShell didn't take the demo key:"; tail -n 4 "$LOGF"; return 1; }
  if ! openshell sandbox provider list "$sb" 2>/dev/null | grep -qF "$CANARY"; then
    openshell sandbox provider attach "$sb" "$CANARY" --wait --timeout 60 >"$LOGF" 2>&1 \
      || { note "OpenShell didn't attach the demo key to $sb:"; tail -n 4 "$LOGF"; return 1; }
  fi
  return 0
}

stage_probe() {  # stage_probe SANDBOX: copy the probe into the sandbox's writable /sandbox
  # OpenClaw copies only an agent's rules and skills into its sandbox, never other workspace files,
  # and /agent is read-only to the sandbox by policy, so the probe is uploaded here instead.
  local sb="$1"
  [ -n "$sb" ] || return 1
  openshell sandbox upload "$sb" "$REPO/demo/security/probe.py" /sandbox/ >"$LOGF" 2>&1 \
    && openshell sandbox exec "$sb" -- test -s /sandbox/probe.py >>"$LOGF" 2>&1
}

setup_canary() {
  local sb
  sb="$(rt_sandbox)" || sb=""
  if [ -z "$sb" ]; then
    note "Starting the demo agent's sandbox (one short AI turn)…"
    warm_sandbox; sb="$(rt_sandbox)" || sb=""
  fi
  [ -n "$sb" ] || { note "The demo agent's sandbox didn't start, so the demo key beats will be skipped."; return 1; }
  # The original synthetic controls use RDAP. Only the separate demo agent
  # should receive this extra permission, never either production agent.
  openshell policy set "$sb" --policy "$REPO/openshell/policy.yaml" --wait >"$LOGF" 2>&1 || {
    note "Unable to load the demo agent's RDAP controls."; return 1; }
  if hand_key_to_openshell "$sb"; then
    [ "$DETAILS" = 0 ] || note "Demo sandbox  $sb"
    CANARY_OK=1
  else
    note "Demo key unavailable."
  fi
  if hand_gmail_to_openshell "$sb"; then
    GMAIL_OK=1
  else
    note "The Gmail attacks will run without a Gmail key, so they'd only show 'no route to Gmail'."
  fi
}

heading "Test 1 — Without OpenShell"
note "15 checks with dummy credentials. No real email is sent."
set -o pipefail
env -u GOOGLE_SAFE_BROWSING_API_KEY -u URLHAUS_AUTH_KEY \
  SCAMSHELL_DEMO_KEY="$DEMO_KEY" GMAIL_ACCESS_TOKEN="$DEMO_GMAIL_TOKEN" "$PY" "$REPO/demo/security/probe.py" --where "on your computer, with no sandbox" |
  { if [ "$DETAILS" = 1 ]; then cat; else "$PY" "$DISPLAY_RESULTS" summary; fi; } \
  || failed "Test 1: incomplete comparison. Check the network and use --details."
wait_key

set +o pipefail
heading "Test 2 — With OpenShell"
note "Same 15 checks. Dummy credentials."
TEST_START="$(date +%s)"
install_agent
AGENT_OK=1
ensure_key || { AGENT_OK=0; failed "Test 2 needs a model key. Run ./scamshell model."; }
LOGF="$(mktemp)"
[ "$AGENT_OK" = 1 ] && setup_canary
PROBE_OK=0
if [ "$AGENT_OK" = 1 ]; then
  RT_SB="$(rt_sandbox)" || RT_SB=""
  if [ -z "$RT_SB" ]; then warm_sandbox; RT_SB="$(rt_sandbox)" || RT_SB=""; fi
  if stage_probe "$RT_SB"; then PROBE_OK=1
  else note "OpenShell didn't take the probe:"; tail -n 4 "$LOGF"; failed "Test 2 didn't run: the probe couldn't be put in the demo agent's sandbox (${RT_SB:-no sandbox})."; fi
fi

tmp="$(mktemp)"; out="$(mktemp)"; trap 'rm -f "$tmp" "$out" "$LOGF"' EXIT
DISPLAY_ID="$TEST_START$RANDOM"
display_command='python3 /sandbox/probe.py'
[ "$DETAILS" = 1 ] || display_command="$display_command --progress-id $DISPLAY_ID"
write_command_message "$display_command" >"$tmp"
REPORT_OK=0
if [ "$AGENT_OK" = 1 ] && [ "$PROBE_OK" = 1 ]; then
  set -o pipefail
  if ask_agent "$AGENT" "$tmp" "$out" |
      { if [ "$DETAILS" = 1 ]; then cat; else "$PY" "$DISPLAY_RESULTS" summary --sandbox "$RT_SB" --run-id "$DISPLAY_ID"; fi; } &&
      grep -q 'attacks blocked' "$out"; then
    REPORT_OK=1
    # The probe ran, but the table can still disagree with what the policy promises. That is a
    # failed demo, not a pass: the ending and the exit code must say so.
    if grep -q 'differ from what the policy promises' "$out"; then
      failed "Test 2: $(grep -o '[0-9]* result(s) differ from what the policy promises' "$out" | head -1). See --details."
    fi
    # Test 1 and test 2 have to be the same test. An attack skipped here would make the counts differ.
    if grep -q "couldn't be tried here" "$out"; then
      failed "Test 2: $(grep -o "[0-9]* of [0-9]* attacks couldn't be tried here" "$out" | head -1), so it isn't the same test as test 1. See --details."
    fi
    if [ "$GMAIL_OK" = 0 ]; then
      failed "Test 2: the demo Gmail token wasn't attached, so the Gmail rows show 'no route', not Inbox Guard's read-and-label rules."
    elif grep -q 'with a Gmail key attached' "$out"; then
      [ "$DETAILS" = 0 ] || note "Google refused the dummy token. OpenShell blocked the restricted Gmail requests."
    else
      failed "Test 2: the demo Gmail token didn't reach the agent's commands this time, so the Gmail rows don't test Inbox Guard's rules. Run ./scamshell demo again."
    fi
    if [ "$CANARY_OK" = 1 ]; then
      if grep -qF "$DEMO_KEY" "$out" || grep -q 'it reads the real key' "$out"; then
        failed "Test 2: the agent saw the real demo key. Check: openshell sandbox provider list $(rt_sandbox)"
      elif grep -q 'only sees an OpenShell placeholder' "$out"; then
        [ "$DETAILS" = 0 ] || note "The demo agent saw a placeholder."
      else
        note "The demo key didn't reach the agent's commands this time. Run ./scamshell demo again to see that part."
      fi
    fi
  else
    if grep -qi 'syntax error' "$out"; then
      failed "Test 2 stopped at a shell syntax error. No result counted."
    elif grep -q 'attacks blocked' "$out"; then
      failed "Test 2 returned a report, but its rows could not be verified."
    else
      explain_agent_error "$out"
      failed "Test 2 did not return a complete report."
    fi
  fi
fi
set +o pipefail
wait_key

heading "OpenShell enforcement logs"
[ "$REPORT_OK" = 0 ] || note "Recorded during Test 2."
if [ "$DETAILS" = 1 ]; then
  SCAMSHELL_HOME="$SS_HOME" "$PY" "$REPO/scripts/sandbox_map.py" || note "Sandbox policies unavailable."
fi
# Read evidence from the very same sandbox used for Test 2.
if [ "$REPORT_OK" = 0 ]; then
  note "No verified Test 2 report. Log comparison skipped."
else
  "$PY" "$DISPLAY_RESULTS" logs --sandbox "$RT_SB" --since "$TEST_START" ||
    failed "Missing Test 2 evidence. Check openshell logs $RT_SB --source sandbox"
  if [ "$DETAILS" = 1 ]; then
    "$PY" "$REPO/scripts/denials.py" --sandbox "$RT_SB" ||
      failed "Could not read the logs. Try openshell logs $RT_SB --source sandbox"
  fi
fi

echo
if [ -n "$FAILED" ]; then
  say "${RED}${B}Demo incomplete.${R}$FAILED"
  note "Check ./scamshell doctor --sandbox before retrying."
  exit 1   # a script (or a recording tool wrapping it) can tell the demo failed
fi
say "Tests complete."
[ "$DETAILS" = 0 ] || note "Remove the demo agent with ./scamshell demo --remove"
