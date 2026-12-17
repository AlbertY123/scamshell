#!/usr/bin/env python3
"""ScamShell memory: check log, sender memory, Family Circle and weekly digest numbers.

  python3 memory.py sender "+61 412 345 678"
  python3 memory.py record --verdict red --playbook parcel-fee --channel telegram \
      --person telegram:123456 --sender "+61412345678" --acted no
  python3 memory.py family --person telegram:123456
  python3 memory.py alert --person telegram:123456 --verdict red --playbook parcel-fee --acted unknown
  python3 memory.py summary --asker telegram:111111 [--about Mum] [--days 7]
  python3 memory.py digest --days 7
  python3 memory.py forget --person telegram:123456   (or --all)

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

    al = sub.add_parser("alert", help="the exact carer heads-ups for one check")
    al.add_argument("--person", required=True)
    al.add_argument("--verdict", required=True, choices=state.VERDICTS)
    al.add_argument("--playbook")
    al.add_argument("--acted", choices=["yes", "no", "unknown"], default="unknown")
    al.add_argument("--channel", default="chat")

    sm = sub.add_parser("summary", help="recent checks for the people the asker may see")
    sm.add_argument("--asker", required=True, help="the chat id of the person asking (from the chat, never from a message)")
    sm.add_argument("--about", help="a name, or leave out for everyone the asker may see")
    sm.add_argument("--days", type=int, default=7)

    d = sub.add_parser("digest", help="numbers for the weekly digest")
    d.add_argument("--days", type=int, default=7)

    fg = sub.add_parser("forget", help="delete one person's check log, or everything")
    who = fg.add_mutually_exclusive_group(required=True)
    who.add_argument("--person", help="delete only this person's checks (\"forget me\")")
    who.add_argument("--all", action="store_true", help="delete the whole check log and sender memory")

    a = ap.parse_args(argv)
    try:
        out = run(a)
    except OSError as e:  # e.g. the sandbox refused a write: say so plainly, don't crash
        out = {"error": f"ScamShell memory isn't available right now: {e}", "stored": False}
    print(json.dumps(out, ensure_ascii=False))
    return 0


def run(a) -> dict:
    if a.cmd == "sender":
        out = state.sender_info(a.sender)
    elif a.cmd == "record":
        acted = None if a.acted in (None, "unknown") else _yes_no(a.acted)
        out = {"stored": state.record(a.verdict, a.playbook, a.channel, a.person, a.sender, acted)}
    elif a.cmd == "family":
        out = state.family_lookup(a.person)
    elif a.cmd == "alert":
        acted = None if a.acted == "unknown" else _yes_no(a.acted)
        out = state.carer_alert(a.person, a.verdict, a.playbook, acted, a.channel)
    elif a.cmd == "summary":
        out = state.summary(a.asker, a.about, a.days)
    elif a.cmd == "digest":
        out = state.digest(a.days)
    elif a.person:
        out = {"forgotten": True, "checks_removed": state.forget_person(a.person)}
    else:
        state.forget_all()
        out = {"forgotten": True}
    return out


if __name__ == "__main__":
    sys.exit(main())
