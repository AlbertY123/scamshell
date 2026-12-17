#!/usr/bin/env python3
"""Score the rules-only baseline on a labelled set of made-up messages.

This measures the checker's ``rule_hint`` alone, with no AI. The live agent makes the
real verdict; eval/run_ai_eval.py scores that. Keeping both shows what the AI adds.

  python3 eval/run_eval.py eval/dataset.jsonl eval/holdout.jsonl
  python3 eval/run_eval.py eval/dataset.jsonl --show-misses

A scam counts as caught when the rule hint is red or amber.
A legit message counts as a false alarm when the rule hint is red or amber.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills", "scam-check", "scripts"))

from scamcheck.core import check_email, check_text  # noqa: E402


def run(path: str, show_misses: bool) -> dict:
    with open(path, encoding="utf-8") as fh:
        rows = [json.loads(l) for l in fh if l.strip()]
    tally = {"scam": {"red": 0, "amber": 0, "green": 0}, "legit": {"red": 0, "amber": 0, "green": 0}}
    misses = []
    for r in rows:
        if r.get("kind") == "email":
            with open(os.path.join(ROOT, r["path"]), "rb") as fh:
                rep = check_email(fh.read(), r.get("country"))
        else:
            rep = check_text(r["text"], r.get("country"))
        floor = rep["rule_hint"]
        tally[r["label"]][floor] += 1
        wrong = (r["label"] == "scam" and floor == "green") or (r["label"] == "legit" and floor != "green")
        if wrong:
            misses.append((r["id"], r["label"], floor, rep["score"], [s["id"] for s in rep["signals"]]))
    scams = sum(tally["scam"].values())
    legit = sum(tally["legit"].values())
    caught = tally["scam"]["red"] + tally["scam"]["amber"]
    false_alarms = tally["legit"]["red"] + tally["legit"]["amber"]
    res = {
        "file": os.path.relpath(path, ROOT),
        "messages": len(rows),
        "scams": scams,
        "scams_caught": caught,
        "scams_red": tally["scam"]["red"],
        "legit": legit,
        "legit_false_alarms": false_alarms,
        "legit_red": tally["legit"]["red"],
        "catch_rate": round(caught / scams, 3) if scams else None,
        "false_alarm_rate": round(false_alarms / legit, 3) if legit else None,
    }
    print(json.dumps(res))
    if show_misses:
        for m in misses:
            print("  miss:", m)
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--show-misses", action="store_true")
    a = ap.parse_args()
    for f in a.files:
        run(f, a.show_misses)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
