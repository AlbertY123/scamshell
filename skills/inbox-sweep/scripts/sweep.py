#!/usr/bin/env python3
"""Inbox Guard: fetch new mail with evidence, then apply the agent's verdicts as labels.

  python3 sweep.py fetch [--max 20] [--source gmail|demo:<folder>]
  python3 sweep.py apply --decisions /sandbox/inbox/decisions.json [--source ...]
  python3 sweep.py week
  python3 sweep.py carer-alerts --carer 111111111

fetch   Reads new inbox mail (never mail it has already checked), runs the scam checker on
        each one, and writes /sandbox/inbox/batch.json for the agent to judge.
apply   Reads the agent's decisions, enforces the red floor, adds one ScamShell label per
        message, logs each check (no content), and prints the alerts to pass on.
week    Inbox numbers for the last 7 days, for the weekly line.
carer-alerts
        Heads-ups waiting for one carer about likely scam emails, then clears them. Only
        when this inbox's owner is a protected person who agreed to share with that carer.

--source demo:<folder> reads .eml files from a folder instead of Gmail, so you can try the
whole flow without connecting a mailbox. Labels then go to a local file.
"""
from __future__ import annotations

import argparse
import email
import email.policy
import email.utils
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILLS = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(SKILLS, "scam-check", "scripts"))
sys.path.insert(0, HERE)

from scamcheck import circle, state  # noqa: E402
from scamcheck.core import check_email, enrich_batch  # noqa: E402

LABELS = {
    "red": "ScamShell/🔴 Likely scam",
    "amber": "ScamShell/🟡 Be careful",
    "green": "ScamShell/✅ Checked",
}
RANK = {"green": 0, "amber": 1, "red": 2}
QUERY = "in:inbox newer_than:2d -in:chats"


def inbox_dir() -> str:
    d = os.environ.get("SCAMSHELL_INBOX") or ("/sandbox/inbox" if os.access("/sandbox", os.W_OK) else
                                               os.path.join(state.state_dir(), "inbox"))
    os.makedirs(d, exist_ok=True)
    return d


def _load(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _save(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


# ------------------------------------------------------------------ sources

class DemoSource:
    """Reads .eml files from a folder and keeps labels in a local file."""

    def __init__(self, folder: str):
        self.folder = folder
        self.label_file = os.path.join(state.state_dir(), "demo_labels.json")

    def new_ids(self, limit: int) -> list[str]:
        return sorted(f for f in os.listdir(self.folder) if f.endswith(".eml"))[:limit]

    def raw(self, msg_id: str) -> bytes:
        with open(os.path.join(self.folder, msg_id), "rb") as fh:
            return fh.read()

    def label(self, msg_id: str, name: str) -> None:
        labels = _load(self.label_file, {})
        labels[msg_id] = name
        _save(self.label_file, labels)


class GmailSource:
    def __init__(self):
        from gmail import Gmail
        self.g = Gmail()
        self._labels = None

    def new_ids(self, limit: int) -> list[str]:
        return self.g.list_message_ids(QUERY, limit=limit * 3)

    def raw(self, msg_id: str) -> bytes:
        return self.g.get_raw(msg_id)[0]

    def label(self, msg_id: str, name: str) -> None:
        if self._labels is None:
            self._labels = self.g.labels()
        self.g.add_labels(msg_id, [self.g.ensure_label(name, self._labels)])


def make_source(spec: str):
    if spec.startswith("demo:"):
        return DemoSource(spec[5:])
    if spec == "gmail":
        return GmailSource()
    raise SystemExit(f"unknown source {spec!r}")


# ------------------------------------------------------------------ commands

def _headers(raw: bytes) -> dict:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    name, addr = email.utils.parseaddr(str(msg.get("From", "")))
    subject = str(msg.get("Subject", ""))
    return {"from_name": name, "from_addr": addr.lower(), "subject": subject[:120]}


def cmd_fetch(source, limit: int, country: str | None) -> dict:
    seen_path = os.path.join(state.state_dir(), "inbox_seen.json")
    seen = _load(seen_path, {})
    box = inbox_dir()
    batch, messages = [], []
    for msg_id in source.new_ids(limit):
        if msg_id in seen or len(messages) >= limit:
            continue
        raw = source.raw(msg_id)
        messages.append((msg_id, _headers(raw), check_email(raw, country, online=False)))
    if messages and os.environ.get("SCAMSHELL_ONLINE", "1") == "1":
        enrich_batch([rep for _, _, rep in messages])
    for msg_id, hdr, rep in messages:
        batch.append({
            "id": msg_id,
            **hdr,
            "verdict_floor": rep["verdict_floor"],
            "rule_hint": rep["rule_hint"],
            "hard_flags": rep["hard_flags"],
            "signals": [s["detail"] for s in rep["signals"][:6]],
            "links": [{"domain": u["registrable"], "official": u["is_official"],
                       "findings": [f["id"] for f in u.get("findings", [])]} for u in rep["urls"][:5]],
            "playbooks": rep["matched_playbooks"],
            "lookups": rep["lookups"],
        })
    _save(os.path.join(box, "batch.json"), batch)
    pending = {b["id"]: {"floor": b["verdict_floor"], "hint": b["rule_hint"], "from": b["from_addr"],
                         "from_name": b["from_name"], "subject": b["subject"],
                         "playbook": (b["playbooks"] or [None])[0], "hard_flags": b["hard_flags"]} for b in batch}
    _save(os.path.join(box, "pending.json"), pending)
    return {"new_messages": len(batch), "batch_file": os.path.join(box, "batch.json"),
            "next": "Judge each message, write decisions.json, then run: sweep.py apply"}


def cmd_apply(source, decisions_path: str) -> dict:
    box = inbox_dir()
    pending = _load(os.path.join(box, "pending.json"), {})
    decisions = {d["id"]: d for d in _load(decisions_path, []) if isinstance(d, dict) and d.get("id")}
    seen_path = os.path.join(state.state_dir(), "inbox_seen.json")
    seen = _load(seen_path, {})
    alerts, counts = [], {"red": 0, "amber": 0, "green": 0}
    owner = (state.family() or {}).get("owner")  # whose inbox this is, so carers' summaries count it
    for msg_id, info in pending.items():
        d = decisions.get(msg_id, {})
        verdict = d.get("verdict") if d.get("verdict") in RANK else info["hint"]
        decided_by = "agent" if d.get("verdict") in RANK else "rules (no decision given)"
        upgraded = False
        if info["floor"] == "red" and verdict != "red":
            verdict, upgraded = "red", True  # the floor holds even if the model was talked down
        playbook = d.get("playbook") or info.get("playbook")
        reason = (d.get("reason") or "")[:200]
        if upgraded:
            reason = "Hard evidence: " + ", ".join(info.get("hard_flags") or ["known scam signal"]).replace("_", " ")
        source.label(msg_id, LABELS[verdict])
        state.record(verdict, playbook if verdict != "green" else None, channel="email", sender=info["from"],
                     person=owner)
        seen[msg_id] = int(time.time())
        counts[verdict] += 1
        if verdict in ("red", "amber"):
            alerts.append({"verdict": verdict, "from": info["from_name"] or info["from"], "subject": info["subject"],
                           "playbook": playbook, "reason": reason,
                           "decided_by": decided_by, "raised_by_floor": upgraded})
    if len(seen) > 5000:  # keep the file small
        seen = dict(sorted(seen.items(), key=lambda kv: kv[1])[-4000:])
    _save(seen_path, seen)
    _save(os.path.join(box, "pending.json"), {})
    alerts.sort(key=lambda a: -RANK[a["verdict"]])
    queued = queue_carer_alerts([a for a in alerts if a["verdict"] == "red"])
    return {"labelled": counts, "alerts": alerts, "carer_alerts_queued": queued,
            "reply": "NO_REPLY" if not any(a["verdict"] == "red" for a in alerts) else "send the alert"}


def _queue_path() -> str:
    return os.path.join(state.state_dir(), "carer-queue.json")


def queue_carer_alerts(reds: list[dict]) -> int:
    """Save one heads-up per carer for each likely scam email. No subject, sender or links."""
    fam = state.family()
    owner = (fam or {}).get("owner")
    if not reds or not owner:
        return 0
    queue = _load(_queue_path(), [])
    n = 0
    for a in reds:
        for item in circle.alert(fam, owner, "red", a.get("playbook"), None, channel="email")["send"]:
            queue.append({"to": item["to"], "text": item["text"], "ts": int(time.time())})
            n += 1
    _save(_queue_path(), queue[-200:])
    return n


def cmd_carer_alerts(carer: str) -> dict:
    to = "telegram:" + circle.norm_id(carer)
    queue = _load(_queue_path(), [])
    mine = [q for q in queue if q.get("to") == to]
    if not mine:
        return {"reply": "NO_REPLY"}
    _save(_queue_path(), [q for q in queue if q.get("to") != to])
    texts = list(dict.fromkeys(q["text"] for q in mine))  # same scam type twice reads once
    if len(mine) > len(texts):
        texts.append(f"({len(mine)} likely scam emails in total, all labelled in Gmail.)")
    return {"reply": "\n\n".join(texts), "count": len(mine)}


def cmd_week() -> dict:
    now = time.time()
    rows = [r for r in state._entries(state.state_dir(), now - 7 * 86400) if r.get("channel") == "email"]
    return {"emails_checked": len(rows), "red": sum(r["verdict"] == "red" for r in rows),
            "amber": sum(r["verdict"] == "amber" for r in rows)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["fetch", "apply", "week", "carer-alerts"])
    ap.add_argument("--carer", help="with carer-alerts: the carer's Telegram id")
    ap.add_argument("--source", default=os.environ.get("SCAMSHELL_INBOX_SOURCE", "gmail"))
    ap.add_argument("--max", type=int, default=20)
    ap.add_argument("--decisions", default=None)
    ap.add_argument("--country", default=os.environ.get("SCAMSHELL_COUNTRY"))
    a = ap.parse_args(argv)
    try:
        if a.cmd == "week":
            out = cmd_week()
        elif a.cmd == "carer-alerts":
            if not a.carer:
                raise ValueError("carer-alerts needs --carer <telegram id>")
            out = cmd_carer_alerts(a.carer)
        elif a.cmd == "fetch":
            out = cmd_fetch(make_source(a.source), a.max, a.country)
        else:
            out = cmd_apply(make_source(a.source), a.decisions or os.path.join(inbox_dir(), "decisions.json"))
    except Exception as e:  # report cleanly to the agent instead of a traceback
        print(json.dumps({"error": str(e)}))
        return 1
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
