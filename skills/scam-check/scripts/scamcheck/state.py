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
import tempfile
import time
from collections import Counter

from . import circle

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


def _candidates() -> list[str]:
    env = os.environ.get("SCAMSHELL_STATE")
    if env:
        return [env]
    # Inside the OpenShell sandbox only /sandbox and /tmp are writable, so try those first.
    return ["/sandbox/state", os.path.join(os.path.expanduser("~"), ".scamshell", "state"),
            os.path.join(tempfile.gettempdir(), "scamshell-state")]


def state_dir() -> str:
    """The first state folder we can really write to.

    os.access() can say yes while the sandbox (Landlock) still says no, so this tries a real
    write before trusting a folder. That's what caused the one-off "permission error" on a
    cold first run.
    """
    last: Exception | None = None
    for path in _candidates():
        if path.startswith("/sandbox/") and not os.path.isdir("/sandbox"):
            continue
        try:
            os.makedirs(path, mode=0o700, exist_ok=True)
            probe = os.path.join(path, ".write-test")
            with open(probe, "w", encoding="utf-8") as fh:
                fh.write("ok")
            os.remove(probe)
            return path
        except OSError as e:
            last = e
    raise PermissionError(f"ScamShell can't write its memory anywhere ({last})")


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


def person_key(person: str, d: str | None = None) -> str:
    """Salted hash of a chat id, the same for "telegram:123", "tg:123" and "123"."""
    return _hash("person", circle.norm_id(person), d or state_dir())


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
    if person and acted is not None:
        # The follow-up answer ("did you tap it?") belongs to the check just made, not a new one.
        updated = _set_acted(d, person_key(person, d), verdict, playbook or None, bool(acted), ts)
        if updated:
            return updated
    entry = {"ts": ts, "verdict": verdict, "playbook": playbook or None, "channel": channel}
    if person:
        entry["person"] = person_key(person, d)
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


FOLLOW_UP_WINDOW = 6 * 3600


def _set_acted(d: str, key: str, verdict: str, playbook, acted: bool, ts: int) -> dict | None:
    """Mark this person's latest matching check from the last few hours as acted on or not."""
    path = os.path.join(d, "checks.jsonl")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    for i in range(len(lines) - 1, -1, -1):
        try:
            e = json.loads(lines[i])
        except ValueError:
            continue
        if e.get("person") != key:
            continue
        if (ts - e.get("ts", 0) > FOLLOW_UP_WINDOW or e.get("verdict") != verdict
                or e.get("playbook") != playbook or e.get("acted") is not None):
            return None
        e["acted"] = acted
        lines[i] = json.dumps(e)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        os.replace(tmp, path)
        return dict(e, updated=True)
    return None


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


def forget_person(person: str) -> int:
    """Delete one person's check log lines. Returns how many were removed."""
    d = state_dir()
    key = person_key(person, d)
    path = os.path.join(d, "checks.jsonl")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return 0
    keep = [ln for ln in lines if f'"person": "{key}"' not in ln]
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.writelines(keep)
    os.replace(tmp, path)
    return len(lines) - len(keep)


def forget_all() -> None:
    d = state_dir()
    for name in ("checks.jsonl", "senders.json"):
        try:
            os.remove(os.path.join(d, name))
        except FileNotFoundError:
            pass


# ---------------------------------------------------------------- Family Circle

FAMILY_ENV = "SCAMSHELL_FAMILY_JSON"


def family_path() -> str:
    env = os.environ.get("SCAMSHELL_FAMILY")
    if env:
        return env
    for p in ("/agent/family.json", os.path.join(os.path.expanduser("~"), ".config", "scamshell", "family.json")):
        if os.path.exists(p):
            return p
    return "/agent/family.json"


def family() -> dict | None:
    """The Family Circle, or None when there isn't one (alerts and summaries then fail closed).

    Inside the sandbox it comes from SCAMSHELL_FAMILY_JSON, which OpenClaw sets from the list on
    your computer each time it runs a command. That beats any family.json in a folder the
    sandbox can write to, so a command there can't plant a list of its own for later turns.
    SCAMSHELL_FAMILY (a path) still wins, for tests and for running the scripts on the host.
    """
    if not os.environ.get("SCAMSHELL_FAMILY"):
        raw = os.environ.get(FAMILY_ENV)
        if raw:
            try:
                return circle.migrate(json.loads(raw))
            except (ValueError, TypeError, AttributeError):
                return None
    return circle.load(family_path())


def family_lookup(person: str) -> dict:
    """Who is this person in the Family Circle, and which carers may hear about them?"""
    return circle.lookup(family(), person)


def carer_alert(person: str, verdict: str, playbook: str | None = None, acted: bool | None = None,
                channel: str = "chat") -> dict:
    """The exact carer heads-ups for one check (see circle.alert)."""
    return circle.alert(family(), person, verdict, playbook, acted, channel)


def summary(asker: str, about: str | None = None, days: int = 7, now: float | None = None) -> dict:
    """Recent checks for the people the asker may see. Counts and scam types only.

    The access check runs here, in code, not in the model's judgement: a user sees only
    themselves, a carer only the people linked to them who agreed to share.
    """
    access = circle.can_see(family(), asker, about)
    if not access["allowed"]:
        return {"allowed": False, "why": access["why"]}
    d = state_dir()
    now = now if now is not None else time.time()
    rows = _entries(d, now - days * 86400)
    people = []
    for p in access["people"]:
        key = person_key(p["id"], d)
        mine = [r for r in rows if r.get("person") == key]
        risky = [r for r in mine if r["verdict"] in ("red", "amber")]
        kinds = Counter(r["playbook"] for r in risky if r.get("playbook"))
        last = max((r["ts"] for r in mine), default=None)
        people.append({
            "name": p["name"],
            "checks": len(mine),
            "red": sum(r["verdict"] == "red" for r in mine),
            "amber": sum(r["verdict"] == "amber" for r in mine),
            "green": sum(r["verdict"] == "green" for r in mine),
            "acted": sum(1 for r in mine if r.get("acted")),
            "scam_types": [{"type": circle.plain(k), "count": c} for k, c in kinds.most_common(3)],
            "days_since_last_check": None if last is None else int((now - last) // 86400),
        })
    return {"allowed": True, "days": days, "people": people,
            "note": "Counts and scam types only. ScamShell never keeps message text."}
