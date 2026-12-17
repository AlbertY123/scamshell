"""Small, private memory for ScamShell: a check log, sender memory and Family Circle.

Nothing here stores message text. The check log keeps the time, verdict, scam type and
channel. Senders and people are stored as salted hashes, so the files say "this number
sent two scams before" without containing the number itself.

State lives in one folder:
  $SCAMSHELL_STATE, else /sandbox/state (inside the OpenShell sandbox), else ~/.scamshell/state
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from collections import Counter

VERDICTS = ("red", "amber", "green")

# One scam to watch for, used by the digest when nothing was caught that week.
WATCH_LIST = [
    ("parcel-fee", "Fake parcel texts asking for a small redelivery fee. Real couriers don't text payment links."),
    ("hi-mum", "\"Hi Mum, new number\" messages. Call the old number before sending any money."),
    ("road-toll", "Unpaid toll texts with a link. Check tolls only in the official toll app or website."),
    ("bank-impersonation", "Calls or texts from \"your bank's fraud team\". Hang up and call the number on your card."),
    ("account-takeover", "Anyone asking for a code sent to your phone. Real companies never ask for it."),
    ("gift-card", "Anyone asking to be paid in gift cards. It is always a scam."),
    ("job-task", "Easy online \"task\" jobs that ask you to pay in first."),
    ("crypto-investment", "Investment tips promising guaranteed returns, often from a new online friend."),
]


def state_dir() -> str:
    env = os.environ.get("SCAMSHELL_STATE")
    if env:
        path = env
    elif os.path.isdir("/sandbox") and os.access("/sandbox", os.W_OK):
        path = "/sandbox/state"
    else:
        path = os.path.join(os.path.expanduser("~"), ".scamshell", "state")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def _salt(d: str) -> bytes:
    p = os.path.join(d, "salt")
    if not os.path.exists(p):
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(secrets.token_hex(16))
        os.chmod(p, 0o600)
    with open(p, encoding="utf-8") as fh:
        return fh.read().strip().encode()


def normalise_sender(sender: str) -> str:
    """Make one key per sender: phone numbers by their last 9 digits, emails lower-cased."""
    s = (sender or "").strip().lower()
    m = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", s)
    if m:
        return "email:" + m.group(0)
    digits = re.sub(r"\D", "", s)
    if len(digits) >= 6:
        return "phone:" + digits[-9:]
    return "name:" + re.sub(r"\s+", " ", s)


def _hash(kind: str, value: str, d: str) -> str:
    return hashlib.sha256(_salt(d) + kind.encode() + b"|" + value.encode()).hexdigest()[:24]


def _load(path: str, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _save(path: str, data) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def sender_info(sender: str) -> dict:
    d = state_dir()
    key = _hash("sender", normalise_sender(sender), d)
    rec = _load(os.path.join(d, "senders.json"), {}).get(key)
    if not rec:
        return {"seen_before": False, "times": 0}
    return {"seen_before": True, "times": rec["times"], "verdicts": rec["verdicts"],
            "playbooks": rec.get("playbooks", {}), "first_seen": rec["first_seen"], "last_seen": rec["last_seen"]}


def record(verdict: str, playbook: str | None = None, channel: str = "chat", person: str | None = None,
           sender: str | None = None, acted: bool | None = None, now: float | None = None) -> dict:
    """Log one finished check. Returns what was stored (no message content)."""
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {VERDICTS}")
    d = state_dir()
    ts = int(now if now is not None else time.time())
    entry = {"ts": ts, "verdict": verdict, "playbook": playbook or None, "channel": channel}
    if person:
        entry["person"] = _hash("person", person.strip().lower(), d)
    if acted is not None:
        entry["acted"] = bool(acted)
    if sender:
        key = _hash("sender", normalise_sender(sender), d)
        entry["sender"] = key
        senders = _load(os.path.join(d, "senders.json"), {})
        rec = senders.setdefault(key, {"times": 0, "verdicts": {}, "playbooks": {}, "first_seen": ts})
        rec["times"] += 1
        rec["verdicts"][verdict] = rec["verdicts"].get(verdict, 0) + 1
        if playbook:
            rec["playbooks"][playbook] = rec["playbooks"].get(playbook, 0) + 1
        rec["last_seen"] = ts
        _save(os.path.join(d, "senders.json"), senders)
    with open(os.path.join(d, "checks.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry


def _entries(d: str, since: float) -> list[dict]:
    out = []
    try:
        with open(os.path.join(d, "checks.jsonl"), encoding="utf-8") as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("ts", 0) >= since:
                    out.append(e)
    except OSError:
        pass
    return out


def digest(days: int = 7, now: float | None = None) -> dict:
    """Counts for the weekly digest. Contains no message content."""
    d = state_dir()
    now = now if now is not None else time.time()
    rows = _entries(d, now - days * 86400)
    by_verdict = Counter(r["verdict"] for r in rows)
    by_channel = Counter(r.get("channel", "chat") for r in rows)
    playbooks = Counter(r["playbook"] for r in rows if r.get("playbook") and r["verdict"] != "green")
    people = {r["person"] for r in rows if r.get("person")}
    acted = sum(1 for r in rows if r.get("acted"))
    if playbooks:
        top_id = playbooks.most_common(1)[0][0]
        watch = next((t for pid, t in WATCH_LIST if pid == top_id), None)
    else:
        top_id, watch = None, None
    if not watch:
        week = int(now // (7 * 86400))
        top_id, watch = WATCH_LIST[week % len(WATCH_LIST)]
    return {
        "days": days,
        "checks": len(rows),
        "red": by_verdict.get("red", 0),
        "amber": by_verdict.get("amber", 0),
        "green": by_verdict.get("green", 0),
        "by_channel": dict(by_channel),
        "top_scams": [{"playbook": p, "count": c} for p, c in playbooks.most_common(3)],
        "people_helped": len(people),
        "times_someone_had_already_acted": acted,
        "watch_for": {"playbook": top_id, "tip": watch},
    }


def forget_all() -> None:
    d = state_dir()
    for name in ("checks.jsonl", "senders.json"):
        try:
            os.remove(os.path.join(d, name))
        except FileNotFoundError:
            pass


# ---------------------------------------------------------------- Family Circle

def family_path() -> str:
    env = os.environ.get("SCAMSHELL_FAMILY")
    if env:
        return env
    for p in ("/agent/family.json", os.path.join(os.path.expanduser("~"), ".config", "scamshell", "family.json")):
        if os.path.exists(p):
            return p
    return "/agent/family.json"


def family_lookup(person: str) -> dict:
    """Who is this person in the Family Circle, and who should get a heads-up?

    family.json is written by the operator during setup and mounted read-only, so a
    scam message can't add itself as a "guardian".
    """
    data = _load(family_path(), None)
    if not data:
        return {"in_family": False, "reason": "no family.json"}
    pid = (person or "").strip().lower().removeprefix("telegram:").removeprefix("tg:")
    members = data.get("members", [])
    me = next((m for m in members if str(m.get("id", "")).lower().removeprefix("telegram:") == pid), None)
    if not me:
        return {"in_family": False}
    guardians = [
        {"name": m.get("name"), "channel": m.get("channel", data.get("channel", "telegram")), "to": m["id"]}
        for m in members
        if m is not me and m.get("role") == "guardian" and m.get("id")
    ]
    share = bool(me.get("share_alerts", False))
    return {
        "in_family": True,
        "name": me.get("name"),
        "role": me.get("role", "member"),
        "share_alerts": share,
        "guardians": guardians if share else [],
        "rule": "Send guardians only the verdict, the scam type and whether the person acted. Never the message itself.",
    }
