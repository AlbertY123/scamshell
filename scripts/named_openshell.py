"""OpenClaw's configured OpenShell command. Translate only our two agent IDs."""
from __future__ import annotations

import os
from pathlib import Path
import shlex
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox_name


def install(cli: str, home: str) -> Path:
    """Pin the real CLI and the same workspace paths used by setup."""
    target = Path.home() / ".config/scamshell/openshell-cli"
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    command = [sys.executable, "-I", str(Path(__file__).resolve()), os.path.abspath(cli),
               os.path.abspath(home)]
    with tempfile.NamedTemporaryFile("w", dir=target.parent, delete=False) as tmp:
        tmp.write('#!/bin/sh\nexec ' + shlex.join(command) + ' "$@"\n')
        os.fchmod(tmp.fileno(), 0o700)
    os.replace(tmp.name, target)
    return target


def translate(cli: str, home: str, args: list[str]) -> list[str]:
    # Match the plugin's name argument only. Never rewrite paths, payloads,
    # provider names, unrelated agents or arguments after a command separator.
    i = 0
    while i < len(args) and args[i] in ("--gateway", "--gateway-endpoint", "--workspace"):
        i += 2
    if args[i:i+1] != ["sandbox"] or len(args) < i + 3:
        return args
    action = args[i+1]
    pos = i + 2
    if action == "create" and args[pos] == "--name":
        pos += 1
    elif action == "upload" and args[pos] == "--no-git-ignore":
        pos += 1
    elif action not in ("get", "delete", "ssh-config", "download", "upload"):
        return args
    if pos >= len(args):
        return args
    runtime = args[pos]
    name = sandbox_name.aliases(home).get(runtime)
    if not name:
        return args
    if action == "create":
        return [*args[:pos], name, "--label", f"{sandbox_name.OWNER}={runtime}", *args[pos+1:]]
    actual = sandbox_name.resolve(runtime, home, [cli, *args[:i]])
    return [*args[:pos], actual, *args[pos+1:]]


if __name__ == "__main__":
    cli, home, *args = sys.argv[1:]
    os.execv(cli, [cli, *translate(cli, home, args)])
