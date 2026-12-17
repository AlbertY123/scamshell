#!/usr/bin/env python3
"""Manage the Family Circle list (~/.scamshell/workspace/family.json).

  python3 scripts/family.py list
  python3 scripts/family.py add --name Mum --id 222222222 --role protected --share true
  python3 scripts/family.py remove --id 222222222

The file is mounted read-only into the agent's sandbox, so a scam message can never add
itself as someone who receives heads-ups.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HOME = os.environ.get("SCAMSHELL_HOME") or os.path.join(os.path.expanduser("~"), ".scamshell")
PATH = os.environ.get("SCAMSHELL_FAMILY") or os.path.join(HOME, "workspace", "family.json")


def load() -> dict:
    try:
        with open(PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"channel": "telegram", "members": []}


def save(data: dict) -> None:
    os.makedirs(os.path.dirname(PATH), exist_ok=True)
    tmp = PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, PATH)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    a_add = sub.add_parser("add")
    a_add.add_argument("--name", required=True)
    a_add.add_argument("--id", required=True)
    a_add.add_argument("--role", choices=["guardian", "protected"], default="protected")
    a_add.add_argument("--share", choices=["true", "false"], default="false")
    a_rm = sub.add_parser("remove")
    a_rm.add_argument("--id", required=True)
    a = ap.parse_args(argv)

    data = load()
    members = data.setdefault("members", [])
    if a.cmd == "list":
        if not members:
            print("Nobody yet. Add someone with: ./scamshell family add")
        for m in members:
            extra = " · shares heads-ups with guardians" if m.get("share_alerts") else ""
            print(f"{m.get('name')}  ({m.get('role')}, telegram {m.get('id')}){extra}")
        return 0
    uid = a.id.strip().removeprefix("telegram:").removeprefix("tg:")
    if not uid.isdigit():
        print("The Telegram user id should be numbers only.", file=sys.stderr)
        return 2
    members[:] = [m for m in members if str(m.get("id")) != uid]
    if a.cmd == "add":
        entry = {"name": a.name.strip(), "id": uid, "role": a.role}
        if a.role == "protected":
            entry["share_alerts"] = a.share == "true"
        members.append(entry)
    save(data)
    print(json.dumps({"saved": PATH, "members": len(members)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
