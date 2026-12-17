#!/usr/bin/env python3
"""The carer demo: what a carer sees, run offline with made-up people and a throwaway folder.

  ./scamshell demo carer            pauses between scenes, for recording
  ./scamshell demo carer --no-pause

It uses ScamShell's real checker, Family Circle rules and summary code, so what you see is what
the agent is given. The agent's own wording in Telegram will differ a little.
Nothing is sent anywhere and nothing is kept.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "skills", "scam-check", "scripts"))

COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
B, D, G, R, C, N = (("\033[1m", "\033[2m", "\033[32m", "\033[31m", "\033[36m", "\033[0m") if COLOR
                    else ("",) * 6)
PAUSE = "--no-pause" not in sys.argv

ALEX, MUM, DAD, SAM = "111111111", "222222222", "333333333", "444444444"


def scene(title: str) -> None:
    if PAUSE and sys.stdin.isatty():
        input(f"\n{D}[press Enter]{N}")
    print(f"\n{B}{C}━━━ {title} ━━━{N}\n")


def chat(who: str, text: str, me: bool = False) -> None:
    side = "      " if me else ""
    print(f"{side}{B}{who}:{N} {text}")


def bot(text: str, to: str) -> None:
    print(f"  {G}🛡️ ScamShell → {to}:{N} {text}")


def words(p: dict) -> str:
    """The plain-words answer the agent is asked to give from the summary numbers."""
    if not p["checks"]:
        return f"{p['name']} hasn't sent me anything to check this week."
    s = f"{p['name']} checked {p['checks']} message{'s' * (p['checks'] != 1)} this week."
    if p["red"]:
        kinds = ", ".join(t["type"] for t in p["scam_types"]) or "a likely scam"
        s += f" {p['red']} {'was a likely scam' if p['red'] == 1 else 'were likely scams'} ({kinds})"
        s += ", and they said they acted on one, so a call would help." if p["acted"] else ", and they didn't act on it."
    else:
        s += " Nothing risky."
    when = p["days_since_last_check"]
    s += " Their last check was " + ("today." if when == 0 else f"{when} days ago.")
    return s


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["SCAMSHELL_STATE"] = os.path.join(tmp, "state")
        os.environ["SCAMSHELL_FAMILY"] = os.path.join(tmp, "family.json")
        from scamcheck import circle, state
        from scamcheck.core import check_text

        family = {"version": 2, "channel": "telegram", "owner": MUM, "members": [
            {"name": "Alex", "id": ALEX, "role": "carer"},
            {"name": "Mum", "id": MUM, "role": "user", "carers": [ALEX], "consent": [ALEX]},
            {"name": "Dad", "id": DAD, "role": "user", "carers": [ALEX], "consent": []},
            {"name": "Sam", "id": SAM, "role": "carer"},
        ]}
        with open(os.environ["SCAMSHELL_FAMILY"], "w", encoding="utf-8") as fh:
            json.dump(family, fh)

        print(f"\n{B}🛡️  ScamShell: the carer demo{N}  {D}(offline, made-up people){N}")
        print(f"\n{B}Mum{N} is a user: ScamShell protects her, and she agreed to share with her carer.")
        print(f"{B}Alex{N} is her carer. {B}Dad{N} is linked to Alex too, but hasn't agreed to share yet.")
        print(f"{B}Sam{N} is a carer for nobody here.")

        scene("1. Mum forwards a text she isn't sure about")
        msg = open(os.path.join(REPO, "demo", "samples", "hi-mum.txt"), encoding="utf-8").read().strip()
        chat("Mum", msg)
        rep = check_text(msg)
        playbook = (rep.get("matched_playbooks") or [None])[0]
        verdict = "red" if "red" in (rep.get("verdict_floor"), rep.get("rule_hint")) else rep.get("rule_hint")
        bot(f"{rep['rule_hint_label']}. This is the \"Hi Mum, new number\" scam. Don't send money. "
            "Call your child on the number you already have.", "Mum")
        state.record(verdict, playbook, channel="telegram", person=MUM, acted=None)

        scene("2. Alex gets a heads-up straight away")
        print(f"{D}The code decides who hears about it. The agent only sends what it's given.{N}")
        for item in circle.alert(state.family(), MUM, verdict, playbook)["send"]:
            bot(item["text"], item["carer"])
        print(f"{D}No message text, no phone number, no amount. Just who, what kind, and a next step.{N}")

        scene("3. Mum says she already replied")
        chat("Mum", "Oh no, I already sent it")
        state.record(verdict, playbook, channel="telegram", person=MUM, acted=True)
        for item in circle.alert(state.family(), MUM, verdict, playbook, acted=True)["send"]:
            bot(item["text"], item["carer"])

        scene("4. Later, Alex asks how Mum is going")
        now = time.time()
        state.record("green", None, channel="telegram", person=MUM, now=now - 86400 * 2)
        chat("Alex", "How is Mum doing?", me=True)
        s = state.summary(ALEX, about="Mum")
        bot(words(s["people"][0]), "Alex")

        scene("5. The privacy lines hold")
        chat("Alex", "And Dad?", me=True)
        r = state.summary(ALEX, about="Dad")
        bot("Dad hasn't chosen to share his checks with you yet." if not r["allowed"] else "?", "Alex")
        print(f"{D}  code said: allowed={r['allowed']} ({r.get('why')}){N}")
        chat("Sam", "How is Mum doing?", me=True)
        r = state.summary(SAM, about="Mum")
        bot("Sorry, I can only share updates about people who've linked you as their carer.", "Sam")
        print(f"{D}  code said: allowed={r['allowed']} ({r.get('why')}){N}")
        chat("Mum", "What has Dad been checking?")
        r = state.summary(MUM, about="Dad")
        bot("I can only tell you about your own checks.", "Mum")
        print(f"{D}  code said: allowed={r['allowed']} ({r.get('why')}){N}")

        print(f"\n{B}{G}That's the carer side.{N} Set it up for real with {B}./scamshell family add{N}.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
