#!/usr/bin/env python3
"""Are ScamShell's sandboxes healthy, and on the image and settings they should be?

`./scamshell doctor` runs this. For each OpenShell sandbox OpenClaw lists for ScamShell's
agents it asks OpenShell for the sandbox's phase (Ready, Provisioning, Error...) and compares
the image with the one ScamShell builds now.

Prints one line per sandbox, tab-separated:  STATUS  NAME  AGENT  DETAIL
STATUS is ok, warn or bad. Prints nothing when no sandbox exists yet (they start on the first
message).

Usage: python3 scripts/sandbox_health.py EXPECTED_IMAGE
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import sandbox_name

AGENTS = ("scamshell", "inbox_guard", "scamshell_redteam")


def _json(out: str):
    """The first JSON object in a CLI's output (OpenClaw can print a banner first)."""
    start = out.find("{")
    if start < 0:
        return None
    try:
        return json.loads(out[start:])
    except ValueError:
        return None


def run(args: list[str], timeout: int = 120) -> str:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def agent_of(key: str) -> str | None:
    for a in AGENTS:
        if key == f"agent:{a}" or key.startswith(f"agent:{a}:"):
            return a
    return None


def check(entries: list[dict], expected: str, phase_of) -> list[tuple[str, str, str, str]]:
    rows = []
    for e in entries:
        key = str(e.get("sessionKey") or e.get("scopeKey") or "")
        agent = agent_of(key)
        backend = str(e.get("backendId") or e.get("backend") or "openshell")
        name = str(e.get("containerName") or e.get("name") or "")
        if not agent or backend != "openshell" or not name:
            continue
        try:
            name = sandbox_name.resolve(name, os.environ.get("SCAMSHELL_HOME") or os.path.expanduser("~/.scamshell"))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            rows.append(("bad", name, agent, "Could not verify OpenShell sandbox ownership"))
            continue
        phase = phase_of(name)
        image = str(e.get("image") or "")
        if phase is None:
            rows.append(("bad", name, agent, "OpenShell doesn't know this sandbox any more (removed outside OpenClaw)"))
        elif phase != "Ready":
            rows.append(("bad", name, agent, f"OpenShell says it is {phase}, so the agent can't run commands"))
        elif image and image != expected:
            rows.append(("warn", name, agent, f"still on {image}, not {expected}"))
        elif e.get("imageMatch") is False:
            rows.append(("warn", name, agent, "started with older ScamShell settings"))
        else:
            rows.append(("ok", name, agent, f"Ready, on {image or expected}"))
    return rows


def openshell_phase(name: str) -> str | None:
    data = _json(run(["openshell", "sandbox", "get", name, "--output", "json"], 60))
    if not isinstance(data, dict):
        return None
    phase = data.get("phase")
    if not phase and isinstance(data.get("status"), dict):
        phase = data["status"].get("phase")
    return str(phase) if phase else "in an unknown state"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    data = _json(run(["openclaw", "sandbox", "list", "--json"]))
    entries = (data or {}).get("containers") or []
    for row in check(entries, argv[0], openshell_phase):
        print("\t".join(row))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
