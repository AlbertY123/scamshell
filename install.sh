#!/usr/bin/env bash
# ScamShell one-line installer.
#
#   curl -fsSL https://raw.githubusercontent.com/AlbertY123/scamshell/main/install.sh | bash
#
# It downloads ScamShell to ~/scamshell (or updates it), then starts the setup wizard,
# which asks before installing or changing anything. Set SCAMSHELL_DIR to use another folder.
set -euo pipefail

REPO_URL="${SCAMSHELL_REPO:-https://github.com/AlbertY123/scamshell.git}"
DIR="${SCAMSHELL_DIR:-$HOME/scamshell}"

say() { printf '%s\n' "$*"; }
command -v git >/dev/null || { say "ScamShell needs git. Install it first (macOS: xcode-select --install; Ubuntu: sudo apt install git)."; exit 1; }
command -v python3 >/dev/null || { say "ScamShell needs Python 3.10 or newer. Get it from python.org."; exit 1; }

if [ -d "$DIR/.git" ]; then
  say "Updating ScamShell in $DIR…"
  git -C "$DIR" pull --ff-only
else
  say "Downloading ScamShell to $DIR…"
  git clone --depth 1 "$REPO_URL" "$DIR"
fi

cd "$DIR"
say ""
say "Downloaded. Try the checker right away with no setup:"
say "  cd $DIR && ./scamshell try \"Your parcel is on hold, pay \$1.99 at https://auspost-redeliver.example\""
say ""
# When piped from curl, stdin is the script, so give the wizard the terminal.
if [ -t 1 ] && [ -r /dev/tty ]; then
  exec ./scamshell setup </dev/tty
else
  say "Next, run: cd $DIR && ./scamshell setup"
fi
