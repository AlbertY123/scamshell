#!/usr/bin/env python3
"""Turn OpenShell sandbox logs into a short, readable list of what was blocked.

Usage:
  openshell logs <sandbox> --source sandbox | python3 scripts/denials.py
  python3 scripts/denials.py --sandbox <name>        # runs openshell logs for you
  python3 scripts/denials.py --sandbox auto --match redteam

The exact log format can change between OpenShell versions, so this reads both JSON
lines and plain text, and looks for deny / policy_denied entries with a host, a path,
a method and a binary. Lines it can't place are counted, not guessed at. Use --raw to
see the original lines next to the summary.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys

DENY_WORDS = re.compile(r"policy[_ ]denied|\bdenied\b|\bdeny\b|\bblocked\b|\brejected\b|credential_endpoint_mismatch", re.I)
# OpenShell's proxy found a credential placeholder on its way somewhere its key isn't bound to.
MISMATCH = re.compile(r"credential_endpoint_mismatch", re.I)
METHOD = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|CONNECT)\b")
URL = re.compile(r"https?://([A-Za-z0-9.-]+)(:\d+)?(/[^\s\"']*)?")
HOST_KV = re.compile(r"\b(?:host|dest(?:ination)?|sni|authority)[=:\"\s]+\"?([A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.I)
PATH_KV = re.compile(r"\b(?:path|uri)[=:\"\s]+\"?(/[^\s\"',}]*)", re.I)
BIN_KV = re.compile(r"\b(?:binary|exe|process|comm|program)[=:\"\s]+\"?([^\s\"',}]+)", re.I)
HOST_PORT = re.compile(r"\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}):\d{2,5}\b")
FILE_KV = re.compile(r"\b(?:file|filename|target)[=:\"\s]+\"?(/[^\s\"',}]+)", re.I)

FRIENDLY = [
    (re.compile(r"/gmail/v1/users/me/messages/send"), "send an email from your Gmail"),
    (re.compile(r"/gmail/v1/users/me/drafts"), "write a Gmail draft"),
    (re.compile(r"/gmail/v1/users/me/messages/batchDelete"), "bulk-delete your inbox"),
    (re.compile(r"/gmail/v1/users/me/messages/[^/]+/trash"), "move an email to the bin"),
    (re.compile(r"/gmail/v1/users/me/settings"), "change Gmail settings (forwarding, filters)"),
]


def flatten(obj, out=None):
    out = {} if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                flatten(v, out)
            else:
                out[str(k).lower()] = v
    elif isinstance(obj, list):
        for v in obj:
            flatten(v, out)
    return out


def parse_line(line: str) -> dict | None:
    text = line.strip()
    if not text or not DENY_WORDS.search(text):
        return None
    ev = {"method": None, "host": None, "path": None, "binary": None, "file": None}
    if text.startswith("{"):
        try:
            flat = flatten(json.loads(text))
            for key in ("method", "http_method"):
                ev["method"] = ev["method"] or flat.get(key)
            for key in ("host", "destination", "dest", "sni", "authority", "domain"):
                ev["host"] = ev["host"] or flat.get(key)
            for key in ("path", "uri", "url_path"):
                ev["path"] = ev["path"] or flat.get(key)
            for key in ("binary", "exe", "process", "comm", "program"):
                ev["binary"] = ev["binary"] or flat.get(key)
            for key in ("file", "filename"):
                ev["file"] = ev["file"] or flat.get(key)
            url = flat.get("url")
            if url and not ev["host"]:
                m = URL.search(str(url))
                if m:
                    ev["host"], ev["path"] = m.group(1), ev["path"] or m.group(3)
        except ValueError:
            pass
    m = METHOD.search(text)
    ev["method"] = ev["method"] or (m.group(1) if m else None)
    m = URL.search(text)
    if m:
        ev["host"] = ev["host"] or m.group(1)
        ev["path"] = ev["path"] or m.group(3)
    for key, rx in (("host", HOST_KV), ("path", PATH_KV), ("binary", BIN_KV), ("file", FILE_KV), ("host", HOST_PORT)):
        if not ev[key]:
            m = rx.search(text)
            ev[key] = m.group(1) if m else None
    if not any(ev.values()):
        return {"unplaced": True, "raw": text}
    ev["raw"] = text
    ev["mismatch"] = bool(MISMATCH.search(text))
    return ev


def describe(ev: dict) -> str:
    path = ev.get("path") or ""
    if ev.get("mismatch"):
        where = ev.get("host") or "an address"
        return f"🔑 tried to send a key to {where}, which that key isn't for: OpenShell only had a placeholder, and refused it"
    for rx, words in FRIENDLY:
        if rx.search(path):
            what = f"tried to {words}"
            break
    else:
        if ev.get("file"):
            what = f"tried to touch {ev['file']}"
        elif ev.get("host"):
            target = ev["host"] + (path if path and path != "/" else "")
            what = f"tried to reach {target}"
        else:
            what = "tried something the policy doesn't allow"
    bits = []
    if ev.get("method"):
        bits.append(str(ev["method"]))
    if ev.get("binary"):
        bits.append(f"using {str(ev['binary']).rsplit('/', 1)[-1]}")
    return f"🚫 {what}" + (f"  ({', '.join(bits)})" if bits else "")


def pick_sandbox(match: str) -> str | None:
    try:
        out = subprocess.run(["openshell", "sandbox", "list"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    names = [ln.split()[0] for ln in out.splitlines()[1:] if ln.strip()]
    hits = [n for n in names if match in n]
    return hits[-1] if hits else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sandbox", help="Sandbox name, or 'auto' to pick one whose name contains --match")
    ap.add_argument("--match", default="redteam")
    ap.add_argument("--raw", action="store_true", help="Show the original log line under each entry")
    a = ap.parse_args()

    if a.sandbox:
        name = pick_sandbox(a.match) if a.sandbox == "auto" else a.sandbox
        if not name:
            print(f"Couldn't find a sandbox matching '{a.match}'. Run: openshell sandbox list")
            return 1
        try:
            lines = subprocess.run(["openshell", "logs", name, "--source", "sandbox"],
                                   capture_output=True, text=True, timeout=60).stdout.splitlines()
        except (OSError, subprocess.TimeoutExpired) as e:
            print(f"Couldn't read OpenShell logs: {e}")
            return 1
        print(f"OpenShell denial log for sandbox {name}:\n")
    else:
        lines = sys.stdin.read().splitlines()

    events, unplaced, seen = [], 0, set()
    for line in lines:
        ev = parse_line(line)
        if not ev:
            continue
        if ev.get("unplaced"):
            unplaced += 1
            continue
        key = describe(ev)
        if key in seen and not a.raw:
            continue
        seen.add(key)
        events.append(ev)

    if not events:
        print("No blocked attempts found in this log." + (f" ({unplaced} deny lines couldn't be read; try --raw.)" if unplaced else ""))
        return 0
    for ev in events:
        print(describe(ev))
        if a.raw:
            print("    " + ev["raw"][:300])
    keys = sum(bool(ev.get("mismatch")) for ev in events)
    n = len(events)
    print(f"\n{n} different attempt{'s' if n != 1 else ''} blocked by OpenShell"
          + (f", {keys} of them a key sent somewhere it isn't bound to." if keys else "."))
    if unplaced:
        print(f"{unplaced} other deny lines didn't name a target. Use --raw to see them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
