#!/usr/bin/env bash
# Look for keys, tokens and personal details before a commit or push.
#   bash scripts/secret_scan.sh          scans every file git would commit
# Exits 1 and lists each hit. Test messages use made-up values, so a hit is worth a look.
set -euo pipefail
cd "$(dirname "$0")/.."

files=()
while IFS= read -r -d '' f; do files+=("$f"); done < <(git ls-files -z --cached --others --exclude-standard)

patterns=(
  'sk-(proj-|ant-)?[A-Za-z0-9_-]{20,}'          # OpenAI / Anthropic keys
  'AIza[0-9A-Za-z_-]{35}'                        # Google API keys
  'GOCSPX-[0-9A-Za-z_-]{20,}'                    # Google OAuth client secrets
  '1//0[0-9A-Za-z_-]{30,}'                       # Google refresh tokens
  'ya29\.[0-9A-Za-z_-]{20,}'                     # Google access tokens
  'gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}'
  'xox[abposr]-[A-Za-z0-9-]{10,}'                # Slack
  '[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}'             # Telegram bot tokens
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  'AKIA[0-9A-Z]{16}'                             # AWS
)
# Known, deliberate addresses: a made-up scammer in a demo email, and a public reporting address.
allow='accounts\.harboursupplies@gmail\.com|report@phishing\.gov\.uk'
bad_paths='(^|/)(\.openclaw|\.scamshell|settings\.env|gmail-token\.json|gmail-client\.json|client_secret_[^/]*\.json|telegram-bot-token|auth-profiles\.json)($|/)'

hits=0
for f in "${files[@]}"; do
  [ -f "$f" ] || continue
  if grep -Eq "$bad_paths" <<<"$f"; then echo "PRIVATE FILE: $f"; hits=$((hits+1)); continue; fi
  case "$f" in *.png|*.gif|*.jpg|*.jpeg|*.mp4|*.pdf) continue ;; esac
  for p in "${patterns[@]}"; do
    if grep -EnI -- "$p" "$f" >/tmp/secret-scan.$$ 2>/dev/null; then
      sed "s#^#$f:#" /tmp/secret-scan.$$ | cut -c1-160; hits=$((hits+1))
    fi
  done
  # Upstream registry contacts in the exact publicsuffix.org snapshot are public.
  # Still scan credentials above. Recheck all addresses if even one byte changes.
  if [ "$f" = skills/scam-check/scripts/scamcheck/public_suffix_list.dat ]; then
    digest="$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$f")"
    if [ "$digest" = 6b5c49ce1c462b04ebeab445561f046fba96546de629df84c0b10765015d278c ]; then continue; fi
  fi
  # Real-looking email addresses (test data uses example domains and noreply addresses).
  if grep -EnoI '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' "$f" 2>/dev/null \
     | grep -Eiv "$allow" | grep -Eiv '@([a-z0-9-]+\.)*(example\.(com|org|net)|example|test|invalid|localhost)|noreply|no-reply|users\.noreply\.github\.com|@[a-z0-9.-]*\.(png|jpg|gif)$|@openclaw|@anthropic\.com|@nvidia' \
     >/tmp/secret-scan.$$; then
    if [ -s /tmp/secret-scan.$$ ]; then sed "s#^#$f: email #" /tmp/secret-scan.$$ | cut -c1-160; hits=$((hits+1)); fi
  fi
done
rm -f /tmp/secret-scan.$$
if [ "$hits" -eq 0 ]; then echo "Secret scan: nothing found in ${#files[@]} files."; else echo "Secret scan: $hits hit(s). Check each one before you commit."; exit 1; fi
