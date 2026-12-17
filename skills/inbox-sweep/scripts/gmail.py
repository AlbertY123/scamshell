"""Minimal Gmail client for Inbox Guard, using only the standard library.

It can do exactly three things: list and read messages, list and create labels, and add
labels to a message. It has no code for sending, drafting, trashing or deleting mail. The
OpenShell Gmail provider (openshell/providers/gmail.yaml) also blocks those requests at
the network layer, so even modified code can't do them.

How it signs in, in order:
  1. $GMAIL_ACCESS_TOKEN. Inside the sandbox this is an OpenShell placeholder, not a real
     token. OpenShell swaps in the real access token as the request leaves the sandbox,
     and its gateway refreshes that token itself. The refresh token and client secret
     never enter the sandbox. This is the normal path.
  2. A JSON file with client_id, client_secret and refresh_token (made by
     scripts/gmail_login.py), for running this script on your own computer:
       $SCAMSHELL_GMAIL_TOKEN   (a path)
       ~/.config/scamshell/gmail-token.json
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://gmail.googleapis.com/gmail/v1/users/me"
TOKEN_URL = "https://oauth2.googleapis.com/token"
TIMEOUT = 20


class GmailError(RuntimeError):
    pass


NOT_ATTACHED = ("Gmail isn't attached to this sandbox. On the computer that runs ScamShell, "
                "run ./scamshell gmail --attach (or ./scamshell gmail to sign in first).")


def load_credentials() -> dict:
    token = os.environ.get("GMAIL_ACCESS_TOKEN")
    if token:
        return {"access_token": token}
    paths = [os.environ.get("SCAMSHELL_GMAIL_TOKEN"),
             os.path.join(os.path.expanduser("~"), ".config", "scamshell", "gmail-token.json")]
    for p in paths:
        if p and os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                return json.load(fh)
    raise GmailError(NOT_ATTACHED)


class Gmail:
    def __init__(self, creds: dict | None = None, opener=None):
        self.creds = creds or load_credentials()
        self._token = None
        self._expires = 0.0
        if self.creds.get("access_token"):
            # Brokered by OpenShell: use it as is and never refresh it here.
            self._token = self.creds["access_token"]
            self._expires = float("inf")
        else:
            for k in ("client_id", "client_secret", "refresh_token"):
                if not self.creds.get(k):
                    raise GmailError(f"Gmail credentials are missing {k}.")
        self._open = opener or urllib.request.urlopen

    # -- plumbing
    def _access_token(self) -> str:
        if self._token and time.time() < self._expires - 60:
            return self._token
        body = urllib.parse.urlencode({
            "client_id": self.creds["client_id"],
            "client_secret": self.creds["client_secret"],
            "refresh_token": self.creds["refresh_token"],
            "grant_type": "refresh_token",
        }).encode()
        req = urllib.request.Request(TOKEN_URL, data=body, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        data = self._request(req)
        self._token = data["access_token"]
        self._expires = time.time() + int(data.get("expires_in", 3600))
        return self._token

    def _request(self, req: urllib.request.Request) -> dict:
        try:
            with self._open(req, timeout=TIMEOUT) as resp:
                text = resp.read().decode("utf-8") or "{}"
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            if "policy_denied" in detail:
                raise GmailError(f"Blocked by the OpenShell policy: {req.get_method()} {urllib.parse.urlsplit(req.full_url).path}")
            if e.code in (400, 401) and "invalid_grant" in detail:
                raise GmailError("Gmail sign-in has expired. On the computer, run ./scamshell gmail again.")
            if e.code == 401 and self._expires == float("inf"):
                raise GmailError("Gmail refused the brokered token. On the computer, run ./scamshell doctor; "
                                 "if the Gmail provider shows a refresh error, run ./scamshell gmail again.")
            raise GmailError(f"Gmail API error {e.code}: {detail}")
        except urllib.error.URLError as e:
            raise GmailError(f"Could not reach Gmail: {e.reason}")
        return json.loads(text)

    def _call(self, method: str, path: str, params: dict | None = None, body: dict | None = None) -> dict:
        url = API + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + self._access_token(),
            "Content-Type": "application/json",
        })
        return self._request(req)

    # -- the allowed operations (read, list labels, create a label, add a label)
    def list_message_ids(self, query: str, limit: int = 25) -> list[str]:
        out, page = [], None
        while len(out) < limit:
            params = {"q": query, "maxResults": min(100, limit - len(out))}
            if page:
                params["pageToken"] = page
            data = self._call("GET", "/messages", params)
            out += [m["id"] for m in data.get("messages", [])]
            page = data.get("nextPageToken")
            if not page:
                break
        return out[:limit]

    def get_raw(self, msg_id: str) -> tuple[bytes, list[str]]:
        data = self._call("GET", f"/messages/{urllib.parse.quote(msg_id)}", {"format": "raw"})
        raw = base64.urlsafe_b64decode(data["raw"] + "=" * (-len(data["raw"]) % 4))
        return raw, data.get("labelIds", [])

    def labels(self) -> dict[str, str]:
        return {l["name"]: l["id"] for l in self._call("GET", "/labels").get("labels", [])}

    def ensure_label(self, name: str, known: dict[str, str]) -> str:
        if name in known:
            return known[name]
        created = self._call("POST", "/labels", body={
            "name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"})
        known[name] = created["id"]
        return created["id"]

    def add_labels(self, msg_id: str, label_ids: list[str]) -> None:
        self._call("POST", f"/messages/{urllib.parse.quote(msg_id)}/modify", body={"addLabelIds": label_ids})
