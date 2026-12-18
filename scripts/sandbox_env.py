#!/usr/bin/env python3
"""The environment OpenClaw gives ScamShell's sandboxes (sandbox.docker.env), as JSON.

No keys ever go here: keys are OpenShell providers. The nulls delete keys an older ScamShell
put in the environment.

The Family Circle goes in as SCAMSHELL_FAMILY_JSON, compact JSON. OpenClaw passes it to every
command it runs in the sandbox, so the checker always reads the list you wrote on this computer,
and nothing a command does inside the sandbox can change what the next one gets.

Usage: python3 scripts/sandbox_env.py COUNTRY FAMILY_JSON_PATH
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "skills", "scam-check", "scripts"))

from scamcheck import circle  # noqa: E402

LIMIT = 32000  # OpenClaw refuses sandbox env values over 32 KiB


def build(country: str, family_path: str) -> dict:
    env = {"SCAMSHELL_COUNTRY": country or "AU", "GOOGLE_SAFE_BROWSING_API_KEY": None,
           "URLHAUS_AUTH_KEY": None, "SCAMSHELL_GMAIL_TOKEN_JSON": None, "SCAMSHELL_FAMILY_JSON": None}
    if os.path.exists(family_path):
        data = circle.load(family_path)
        if data is None:
            raise ValueError(f"{family_path} isn't valid JSON")
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        if len(text.encode("utf-8")) > LIMIT:
            raise ValueError("the family list is too long to hand to the sandbox")
        env["SCAMSHELL_FAMILY_JSON"] = text
    return env


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    try:
        print(json.dumps(build(argv[0], argv[1]), ensure_ascii=False))
    except ValueError as e:
        print(f"sandbox_env: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
