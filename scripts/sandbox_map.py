#!/usr/bin/env python3
"""Show, for each ScamShell agent, what OpenShell lets its sandbox reach and which keys it holds.

This reads OpenShell itself, not ScamShell's config files, so it shows what is actually
enforced:
  - the hosts in the sandbox's effective policy (`openshell policy get <sandbox> --full`),
    which includes the endpoints each attached provider adds
  - the providers attached to the sandbox (`openshell sandbox provider list <sandbox>`).
    The sandbox only ever sees placeholders for their keys.

Usage:
  python3 scripts/sandbox_map.py                 every ScamShell agent that has a sandbox
  python3 scripts/sandbox_map.py --agent scamshell_redteam
  python3 scripts/sandbox_map.py --name-only --agent scamshell_redteam   print the sandbox name
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sandbox_name  # noqa: E402

HOME = os.environ.get("SCAMSHELL_HOME") or os.path.join(os.path.expanduser("~"), ".scamshell")
AGENTS = [
    ("scamshell", "ScamShell (chats with people)", "workspace"),
    ("inbox_guard", "Inbox Guard (checks Gmail)", "workspace-inbox"),
    ("scamshell_redteam", "Demo agent (rules removed)", "workspace-redteam"),
]
PROVIDERS = {
    "scamshell-gmail": "Gmail, read and label only",
    "scamshell-safe-browsing": "Google Safe Browsing key",
    "scamshell-urlhaus": "URLhaus key",
    "scamshell-demo-canary": "the demo's made-up key (./scamshell demo)",
    "scamshell-demo-gmail": "the demo's made-up Gmail token, under Inbox Guard's rules (./scamshell demo)",
}
HOST_RE = re.compile(r"""["']?host["']?\s*[:=]\s*["']?([A-Za-z0-9.\-]+)""")


def run(args: list[str], timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def find_sandbox(agent: str, folder: str) -> str | None:
    for name in sandbox_name.candidates(agent, os.path.join(HOME, folder)):
        if run(["openshell", "sandbox", "get", name])[0] == 0:
            return name
    return None


def hosts(sandbox: str) -> list[str]:
    code, out = run(["openshell", "policy", "get", sandbox, "--full"])
    if code != 0:
        return []
    seen = []
    for h in HOST_RE.findall(out):
        if h not in seen and "." in h:
            seen.append(h)
    return seen


def providers(sandbox: str) -> list[str]:
    code, out = run(["openshell", "sandbox", "provider", "list", sandbox])
    if code != 0:
        return []
    return [p for p in PROVIDERS if re.search(rf"\b{re.escape(p)}\b", out)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", help="Only this agent id")
    ap.add_argument("--name-only", action="store_true", help="Print only the sandbox name")
    a = ap.parse_args()
    agents = [x for x in AGENTS if not a.agent or x[0] == a.agent]
    if not agents:
        print(f"Unknown agent {a.agent}. Known: {', '.join(x[0] for x in AGENTS)}", file=sys.stderr)
        return 2

    shown = 0
    for agent, label, folder in agents:
        sb = find_sandbox(agent, folder)
        if a.name_only:
            if sb:
                print(sb)
                return 0
            return 1
        if not sb:
            continue
        shown += 1
        reach = hosts(sb)
        keys = providers(sb)
        print(f"\n{label}  ·  sandbox {sb}")
        print("  Can reach:   " + (", ".join(reach) if reach else "(couldn't read the policy)"))
        print("  Keys, as OpenShell placeholders only:   " +
              ("; ".join(PROVIDERS[k] for k in keys) if keys else "none"))
        if agent == "scamshell_redteam" and "scamshell-demo-gmail" in keys and "scamshell-gmail" not in keys:
            print("  Gmail:   a made-up token under Inbox Guard's exact rules (demo only): read and label;"
                  " send, delete, trash and settings are denied. Your real inbox isn't attached.")
        elif agent != "inbox_guard":
            ok = "scamshell-gmail" not in keys and not any("gmail" in h for h in reach)
            print("  Gmail:   " + ("no route at all" if ok else "ATTACHED, which ScamShell never does. "
                                   "Run: ./scamshell doctor"))
        else:
            print("  Gmail:   " + ("read and label only; send, delete, trash and settings are denied"
                                   if "scamshell-gmail" in keys else "not attached (./scamshell gmail --attach)"))
    if not shown:
        print("No ScamShell sandboxes are running yet. OpenClaw starts one on an agent's first tool call.")
        return 1
    print("\nAll real keys stay with the OpenShell gateway on this computer. OpenShell adds a key")
    print("to a request only as it leaves for the one service that key belongs to.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
