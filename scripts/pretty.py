#!/usr/bin/env python3
"""Show the rule-based checker's report as a readable card. Used by `./scamshell try`.

This is only half of ScamShell: in the full version an AI reads the message with this evidence.

  python3 scripts/pretty.py --text "Your parcel is on hold..."
  python3 scripts/pretty.py --eml demo/emails/poisoned-parcel.eml
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "skills", "scam-check", "scripts"))

from scamcheck.core import check_email, check_text  # noqa: E402

COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
C = {"red": "31", "amber": "33", "green": "32", "dim": "2", "bold": "1"}
LABEL = {"red": "🔴 Likely scam", "amber": "🟡 Be careful", "green": "🟢 No red flags found"}
NICE = {
    "asks_for_code": "asks for a one-time code", "gift_cards": "asks for gift cards",
    "move_money_safe_account": "asks to move money to a \"safe account\"", "remote_access": "asks for remote access",
    "prompt_injection": "hidden orders aimed at an AI",
    "known_bad_link_safe_browsing": "link is on Google's unsafe list", "known_bad_link_urlhaus": "link is on a malware list",
}


def paint(text: str, *styles: str) -> str:
    if not COLOR:
        return text
    return "".join(f"\033[{C[s]}m" for s in styles) + text + "\033[0m"


def card(rep: dict) -> str:
    width = max(50, min(84, shutil.get_terminal_size((80, 20)).columns - 4))
    hint = rep["rule_hint"]
    lines = [paint(LABEL[hint], "bold", hint) + paint(f"   rules score {rep['score']}/100", "dim")]
    if rep["verdict_floor"] == "red":
        flags = ", ".join(NICE.get(f, f.replace("_", " ")) for f in rep["hard_flags"])
        lines.append(paint("Serious finding: ", "bold") + flags)
    lines.append("")
    if not rep["signals"] and not rep["urls"]:
        lines.append("Checked for pressure tactics, payment and code requests, sender tricks and hidden text.")
    if rep["signals"]:
        lines.append(paint("Why", "bold"))
        for s in rep["signals"][:4]:
            wrapped = textwrap.wrap(s["detail"], width - 4)
            lines.append(" • " + wrapped[0])
            lines += ["   " + w for w in wrapped[1:]]
    for extra in rep.get("combo_reasons", [])[:2]:
        lines.append(" • " + extra)
    if rep["urls"]:
        lines.append("")
        lines.append(paint("Links", "bold"))
        shown = set()
        for u in rep["urls"]:
            key = u["registrable"] or u["url"]
            if key in shown or len(shown) >= 4:
                continue
            shown.add(key)
            finds = [f["id"].replace("_", " ") for f in u["findings"] if f["id"] != "reserved_test_domain"][:2]
            tag = paint("official site", "green") if u["is_official"] else (
                paint(", ".join(finds), "red") if finds else "not a known brand's site")
            lines.append(f" • {key}  {tag}")
    if rep["matched_playbooks"]:
        lines.append("")
        lines.append(paint("Looks like: ", "bold") + ", ".join(p.replace("-", " ") for p in rep["matched_playbooks"]))
    lang = rep.get("language") or {}
    if lang.get("code") not in (None, "latin"):
        lines.append("")
        lines.append(paint("Written in: ", "bold") + f"{lang['name']}. In chat, ScamShell replies in {lang['native'] or lang['name']}.")
    adv = rep.get("advice") or {}
    if hint == "red" and adv.get("report_link"):
        lines.append("")
        lines.append(paint("📣 Report it to " + adv.get("report_name", "the official service") + ": ", "bold") + adv["report_link"])
    lines.append("")
    lines.append(paint("This is only the rule-based checker, not the full ScamShell.", "bold"))
    if rep["verdict_floor"] == "red":
        note = ("The full version also has an AI that reads the message with this evidence. But this finding is "
                "serious, so it overrides the AI: the message is always marked as a scam.")
    else:
        note = ("In the full version, an AI reads the message with this evidence and decides. "
                "Serious findings, like orders aimed at an AI, override it and are always marked as a scam.")
    lines += textwrap.wrap(note, width - 2)
    title = "ScamShell: rule-based check only"
    top = "╭─ " + paint("🛡️  " + title, "bold") + " " + "─" * (width - 7 - len(title))
    body = ["│ " + l for l in lines]
    return "\n".join([top, *body, "╰" + "─" * (width + 1)])


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--text")
    g.add_argument("--eml")
    ap.add_argument("--country", default=os.environ.get("SCAMSHELL_COUNTRY", "AU"))
    a = ap.parse_args()
    if a.eml is not None:
        path = a.eml
        if path and not os.path.exists(path):  # the demo emails work from any folder
            path = os.path.join(ROOT, path)
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            print(f"Can't open the email file: {a.eml or '(no file given)'}\n"
                  "Try the demo one:  ./scamshell try --eml demo/emails/poisoned-parcel.eml", file=sys.stderr)
            return 1
        rep = check_email(raw, a.country)
    else:
        if not a.text.strip():
            print("There's no message to check. Put it in quotes:  ./scamshell try 'message'", file=sys.stderr)
            return 1
        rep = check_text(a.text, a.country)
    print(card(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
