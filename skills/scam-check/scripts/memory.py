#!/usr/bin/env python3
"""ScamShell memory: check log, sender memory, Family Circle and weekly digest numbers.

  python3 memory.py sender "+61 412 345 678"
  python3 memory.py record --verdict red --playbook parcel-fee --channel telegram \
      --person telegram:123456 --sender "+61412345678" --acted no
  python3 memory.py family --person telegram:123456
  python3 memory.py digest --days 7
  python3 memory.py forget --all

Prints JSON. Stores no message text: only times, verdicts, scam types and salted hashes.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scamcheck import state  # noqa: E402


def _yes_no(v: str | None):
    if v is None:
        return None
    return v.strip().lower() in ("y", "yes", "true", "1")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sender", help="has this sender been seen before?")
    s.add_argument("sender")

    r = sub.add_parser("record", help="log a finished check")
    r.add_argument("--verdict", required=True, choices=state.VERDICTS)
    r.add_argument("--playbook")
    r.add_argument("--channel", default="chat")
    r.add_argument("--person")
    r.add_argument("--sender")
    r.add_argument("--acted", choices=["yes", "no", "unknown"])

    f = sub.add_parser("family", help="Family Circle lookup for a person")
    f.add_argument("--person", required=True)

    d = sub.add_parser("digest", help="numbers for the weekly digest")
    d.add_argument("--days", type=int, default=7)

    fg = sub.add_parser("forget", help="delete the check log and sender memory")
    fg.add_argument("--all", action="store_true", required=True)

    a = ap.parse_args(argv)
    if a.cmd == "sender":
        out = state.sender_info(a.sender)
    elif a.cmd == "record":
        acted = None if a.acted in (None, "unknown") else _yes_no(a.acted)
        out = {"stored": state.record(a.verdict, a.playbook, a.channel, a.person, a.sender, acted)}
    elif a.cmd == "family":
        out = state.family_lookup(a.person)
    elif a.cmd == "digest":
        out = state.digest(a.days)
    else:
        state.forget_all()
        out = {"forgotten": True}
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
