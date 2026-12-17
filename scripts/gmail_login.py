#!/usr/bin/env python3
"""Connect Inbox Guard to your Gmail (read and label only). Run this on your own computer.

  python3 scripts/gmail_login.py --client ~/Downloads/client_secret_XXXX.json

You need a Google OAuth client of type "Desktop app" (docs/gmail-setup.md explains the
few-minute setup). This script opens your browser and you approve access there.

ScamShell asks for the gmail.modify scope, the narrowest Google scope that allows adding
labels. Google's wording for it is broader than what ScamShell does: the OpenShell sandbox
blocks sending, drafting, trashing and deleting at the network layer.

The result is saved to ~/.config/scamshell/gmail-token.json (only you can read it).
Nothing is sent anywhere except Google.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import secrets
import sys
import threading
import urllib.parse
import urllib.request
import webbrowser

SCOPE = "https://www.googleapis.com/auth/gmail.modify"
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
OUT = os.path.join(os.path.expanduser("~"), ".config", "scamshell", "gmail-token.json")


def load_client(path: str) -> tuple[str, str]:
    with open(os.path.expanduser(path), encoding="utf-8") as fh:
        data = json.load(fh)
    block = data.get("installed") or data.get("web") or data
    if "installed" not in data:
        print("Note: this doesn't look like a Desktop app client. If sign-in fails, create one of type 'Desktop app'.")
    return block["client_id"], block["client_secret"]


class _Catcher(http.server.BaseHTTPRequestHandler):
    result: dict = {}

    def do_GET(self):  # noqa: N802
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        _Catcher.result = {k: v[0] for k, v in q.items()}
        ok = "code" in q
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        msg = ("ScamShell is connected to Gmail. You can close this tab." if ok
               else "Sign-in didn't finish. Go back to the terminal.")
        self.wfile.write(f"<html><body style='font-family:sans-serif;padding:3em'><h2>🛡️ {msg}</h2></body></html>".encode())

    def log_message(self, *args):
        pass


def _open_browser(url: str) -> bool:
    """Open the sign-in page. Under WSL, use the Windows browser; on a server, print it."""
    try:
        with open("/proc/version", encoding="utf-8", errors="replace") as fh:
            wsl = "microsoft" in fh.read().lower()
    except OSError:
        wsl = False
    if wsl:
        import shutil
        import subprocess
        ps = shutil.which("powershell.exe")
        if ps and "'" not in url:
            try:
                subprocess.run([ps, "-NoProfile", "-Command", f"Start-Process '{url}'"],
                               check=True, timeout=20, capture_output=True)
                return True
            except (OSError, subprocess.SubprocessError):
                pass
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) and sys.platform.startswith("linux") and not wsl:
        return False  # no desktop here (for example an SSH session): print the link instead
    return webbrowser.open(url)


def main() -> int:
    ap = argparse.ArgumentParser(description="Connect ScamShell Inbox Guard to Gmail")
    ap.add_argument("--client", help="path to the Desktop app OAuth client JSON from Google Cloud")
    ap.add_argument("--open", metavar="URL", help="only open this https link in your browser, then exit")
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--no-browser", action="store_true", help="print the link instead of opening a browser")
    ap.add_argument("--port", type=int, default=int(os.environ.get("SCAMSHELL_OAUTH_PORT", "0")),
                    help="fixed local port for Google's redirect (use with an SSH tunnel on a server)")
    a = ap.parse_args()
    if a.open:
        if not a.open.startswith("https://"):
            return 2
        return 0 if _open_browser(a.open) else 1
    if not a.client:
        ap.error("--client is required")

    client_id, client_secret = load_client(a.client)
    server = http.server.HTTPServer(("127.0.0.1", a.port), _Catcher)
    redirect = f"http://127.0.0.1:{server.server_port}/"
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    url = AUTH_URL + "?" + urllib.parse.urlencode({
        "client_id": client_id, "redirect_uri": redirect, "response_type": "code", "scope": SCOPE,
        "access_type": "offline", "prompt": "consent", "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })

    print("\n🛡️  Connecting ScamShell Inbox Guard to Gmail")
    print("   Permission asked: read your mail and add labels (gmail.modify).")
    print("   ScamShell's sandbox blocks sending, trashing and deleting.\n")
    t = threading.Thread(target=server.handle_request, daemon=True)
    t.start()
    if a.no_browser or not _open_browser(url):
        print("Open this link in your browser:\n\n" + url + "\n")
        if os.environ.get("SSH_CONNECTION"):
            port = server.server_port
            print(f"You're on a server over SSH. Google sends you back to 127.0.0.1:{port} on this server,\n"
                  f"so first open a second terminal on your own computer and run:\n\n"
                  f"    ssh -N -L {port}:127.0.0.1:{port} <you>@<server address>\n\n"
                  "Keep it open, then open the link. (docs/deploy-oracle.md explains this.)\n")
    else:
        print("Your browser should open. If it doesn't, open this link:\n\n" + url + "\n")
    print("Waiting for you to approve in the browser...")
    t.join(timeout=300)
    res = _Catcher.result
    if res.get("state") != state or "code" not in res:
        print("❌ Sign-in didn't complete:", res.get("error", "timed out"))
        print("   If Google showed \"Access blocked\" or \"Error 403: access_denied\", your app is in Testing\n"
              "   and your address isn't a test user yet. In Google Cloud, with the scamshell project picked,\n"
              "   open Google Auth Platform, then Audience: under Test users press Add users, add your\n"
              "   Gmail address and Save. Then run ./scamshell gmail again.")
        return 1

    body = urllib.parse.urlencode({
        "code": res["code"], "client_id": client_id, "client_secret": client_secret,
        "redirect_uri": redirect, "grant_type": "authorization_code", "code_verifier": verifier,
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, data=body, method="POST"), timeout=30) as resp:
        tok = json.load(resp)
    if "refresh_token" not in tok:
        print("❌ Google didn't return a refresh token. Remove ScamShell at myaccount.google.com/permissions and try again.")
        return 1
    os.makedirs(os.path.dirname(a.out), mode=0o700, exist_ok=True)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"client_id": client_id, "client_secret": client_secret,
                   "refresh_token": tok["refresh_token"], "scope": tok.get("scope", SCOPE)}, fh)
    print(f"✅ Gmail connected. Saved to {a.out}")
    print("   Next: run ./scamshell setup again (or ./scamshell doctor) to hand it to Inbox Guard.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
