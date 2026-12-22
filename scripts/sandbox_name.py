#!/usr/bin/env python3
"""Find the OpenShell sandbox that OpenClaw runs an agent in.

OpenClaw keeps a hashed runtime ID. The configured CLI maps our two IDs to
readable OpenShell names and labels each sandbox with its owner. ScamShell needs
the name to attach the Gmail provider to Inbox Guard's sandbox alone, and the demo
needs it to read the right denial log.

Usage:
  python3 scripts/sandbox_name.py inbox_guard ~/.scamshell/workspace-inbox
  python3 scripts/sandbox_name.py inbox_guard ~/.scamshell/workspace-inbox --all

Prefer the verified readable name. For older installations, try the registered
and computed runtime IDs. With --all, print every candidate, one per line.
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


OWNER = "scamshell-runtime"


def aliases(home: str) -> dict[str, str]:
    return {computed_name(scope_key(agent, os.path.join(home, folder))): name
            for agent, folder, name in (("scamshell", "workspace", "scamshell"),
                                        ("inbox_guard", "workspace-inbox", "inbox-guard"))}


def resolve(runtime: str, home: str, cli=("openshell",)) -> str:
    """Keep old installations usable, and never adopt an unrelated named sandbox."""
    name = aliases(home).get(runtime)
    if not name:
        return runtime
    result = subprocess.run([*cli, "sandbox", "get", name, "-o", "json"], stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=15)
    if result.returncode:
        if "sandbox not found" in result.stderr.lower():
            return runtime
        raise RuntimeError(f"Cannot verify OpenShell sandbox {name}")
    info = json.loads(result.stdout)
    if info.get("name") != name or (info.get("labels") or {}).get(OWNER) != runtime:
        raise RuntimeError(f"OpenShell name {name} is already in use by another workspace")
    return name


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
    key = computed_name(scope_key(agent_id, workspace))
    actual = resolve(key, os.path.dirname(os.path.abspath(workspace)))
    if actual != key:
        return [actual]
    seen, out = set(), []
    for n in listed_names(agent_id)[::-1] + [key]:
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
