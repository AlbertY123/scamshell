#!/usr/bin/env python3
"""Find the OpenShell sandbox that OpenClaw runs an agent in.

OpenClaw names each OpenShell sandbox after a hash of the agent and its workspace
(for example oc-0k3x9...), so the name never contains the agent's id. ScamShell needs
the name to attach the Gmail provider to Inbox Guard's sandbox alone, and the demo
needs it to read the right denial log.

Usage:
  python3 scripts/sandbox_name.py inbox_guard ~/.scamshell/workspace-inbox
  python3 scripts/sandbox_name.py inbox_guard ~/.scamshell/workspace-inbox --all

Prints the name OpenClaw reports for that agent (`openclaw sandbox list --json`) and
falls back to the name OpenClaw's OpenShell plugin would give it. With --all it prints
every candidate, one per line, so a caller can try each.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

WORKSPACE_SUFFIX = re.compile(r":workspace:[a-f0-9]{32}$", re.I)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _base36(n: int) -> str:
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while n:
        n, r = divmod(n, 36)
        out = digits[r] + out
    return out or "0"


def scope_key(agent_id: str, workspace: str) -> str:
    """OpenClaw's scope key for sandbox scope "agent" (resolveSandboxScopeKey)."""
    path = os.path.abspath(os.path.expanduser(workspace))
    return f"agent:{agent_id.strip().lower()}:workspace:{_sha(path)[:32]}"


def computed_name(key: str) -> str:
    """OpenClaw's OpenShell plugin naming (buildOpenShellSandboxName)."""
    key = key.strip() or "session"
    if WORKSPACE_SUFFIX.search(key):
        return "oc-" + _base36(int(_sha(key)[:20], 16)).rjust(16, "0")
    return "oc-" + _sha(key)[:16]


def listed_names(agent_id: str) -> list[str]:
    """Names OpenClaw itself reports for this agent's OpenShell sandboxes, newest last."""
    try:
        out = subprocess.run(["openclaw", "sandbox", "list", "--json"], capture_output=True,
                             text=True, timeout=120).stdout
        data = json.loads(out[out.index("{"):]) if "{" in out else {}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    names = []
    for entry in data.get("containers") or []:
        key = str(entry.get("sessionKey") or entry.get("scopeKey") or "")
        backend = str(entry.get("backendId") or entry.get("backend") or "openshell")
        name = entry.get("containerName") or entry.get("name")
        if name and backend == "openshell" and key.startswith(f"agent:{agent_id}:"):
            names.append(str(name))
    return names


def candidates(agent_id: str, workspace: str) -> list[str]:
    seen, out = set(), []
    for n in listed_names(agent_id)[::-1] + [computed_name(scope_key(agent_id, workspace))]:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("agent")
    ap.add_argument("workspace")
    ap.add_argument("--all", action="store_true")
    a = ap.parse_args()
    names = candidates(a.agent, a.workspace)
    print("\n".join(names if a.all else names[:1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
