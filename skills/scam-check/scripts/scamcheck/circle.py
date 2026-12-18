"""Family Circle: carers and the people they look after.

Two kinds of account:

  carer  A family member, friend or support worker. Gets a heads-up when ScamShell catches a
         likely scam for someone they look after, and can ask "how is Mum doing?".
  user   Someone ScamShell protects. Forwards messages, gets verdicts. Sees only their own data.

A user lists their carers in `carers`, and `consent` lists the carers they agreed to share with.
Each carer needs the person's own OK: a linked carer without it gets nothing, no alerts and no
summaries. (Older files hold `consent: true/false`, which is read as "all linked carers" / "none".)

family.json is written on the host by `./scamshell setup` or `./scamshell family`. The sandbox
gets a copy as the SCAMSHELL_FAMILY_JSON environment value (scripts/sandbox_env.py), which
nothing inside the sandbox can change for the next command, so a scam message can never make
itself someone's carer.

  {
    "version": 2,
    "channel": "telegram",
    "owner": "111111111",
    "members": [
      {"name": "Alex", "id": "111111111", "role": "carer"},
      {"name": "Mum",  "id": "222222222", "role": "user", "carers": ["111111111"],
       "consent": ["111111111"]}
    ]
  }

Older files (role "guardian" / "protected" with "share_alerts") are read as carers / users,
with every guardian linked to every protected person who agreed to share.

Nothing here stores or returns message text, links, numbers or amounts.
"""
from __future__ import annotations

import json
import os

ROLES = ("carer", "user")

# Plain words for each scam type, for messages to carers.
PLAIN = {
    "parcel-fee": "a fake parcel fee text",
    "hi-mum": "a \"Hi Mum, new number\" scam",
    "road-toll": "a fake unpaid toll text",
    "bank-impersonation": "someone pretending to be their bank",
    "account-takeover": "someone trying to get a login code",
    "gift-card": "a request to pay in gift cards",
    "job-task": "a fake online job",
    "crypto-investment": "a fake investment offer",
    "tax-office": "someone pretending to be the tax office",
    "tech-support": "a fake tech support message",
    "romance": "a romance scam",
    "prize": "a fake prize",
    "invoice-change": "a fake invoice or changed bank details",
    "refund-overpayment": "a fake refund or overpayment",
    "marketplace-qr": "a marketplace payment scam",
    "brand-impersonation": "a message pretending to be a well-known company",
    "ai-injection": "a message trying to trick ScamShell itself",
}

# One next step for the carer, by scam type. The default fits every case.
CARER_STEP = {
    "hi-mum": "Give them a call and remind them to ring the old number before sending money.",
    "bank-impersonation": "Give them a call and remind them to hang up and ring the number on their card.",
    "account-takeover": "Give them a call and check they didn't share a code.",
    "gift-card": "Give them a call and check they haven't bought any gift cards.",
    "tech-support": "Give them a call and check nobody got remote access to their computer.",
    "romance": "Have a gentle chat with them. Romance scams can take a while to accept.",
    "crypto-investment": "Give them a call and check they haven't sent any money or crypto.",
}
DEFAULT_STEP = "It might be worth a quick call to check they haven't tapped, paid or replied."
ACTED_STEP = ("Please call them now. If money or card details went, help them ring their bank straight "
              "away. They already have the recovery steps from me.")


def plain(playbook: str | None) -> str:
    return PLAIN.get(playbook or "", "a likely scam")


def norm_id(value) -> str:
    """One form for a chat id: digits only, no 'telegram:' or 'tg:' in front."""
    s = str(value or "").strip().lower()
    for p in ("telegram:", "tg:"):
        if s.startswith(p):
            s = s[len(p):]
    return s


def migrate(data: dict | None) -> dict:
    """Read any family.json version and return the version 2 shape."""
    data = dict(data or {})
    members = [dict(m) for m in data.get("members", []) if isinstance(m, dict)]
    old = any(m.get("role") in ("guardian", "protected") for m in members)
    if old:
        guardians = [norm_id(m.get("id")) for m in members if m.get("role") == "guardian"]
        for m in members:
            if m.get("role") == "guardian":
                m["role"] = "carer"
            elif m.get("role") == "protected":
                m["role"] = "user"
                share = bool(m.pop("share_alerts", False))
                m.setdefault("consent", share)
                m.setdefault("carers", [g for g in guardians if g != norm_id(m.get("id"))])
    for m in members:
        m["id"] = norm_id(m.get("id"))
        if m.get("role") not in ROLES:
            m["role"] = "user"
        if m["role"] == "user":
            m["carers"] = [norm_id(c) for c in m.get("carers", []) if norm_id(c)]
            raw = m.get("consent", False)
            if isinstance(raw, list):
                ok = {norm_id(c) for c in raw}
                m["consent"] = [c for c in m["carers"] if c in ok]
            else:
                m["consent"] = list(m["carers"]) if raw is True else []
    out = {"version": 2, "channel": data.get("channel", "telegram"), "members": members}
    if data.get("owner"):
        out["owner"] = norm_id(data["owner"])
    return out


def empty() -> dict:
    return {"version": 2, "channel": "telegram", "members": []}


def load(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return migrate(json.load(fh))
    except (OSError, ValueError):
        return None


def member(data: dict, person) -> dict | None:
    pid = norm_id(person)
    return next((m for m in data.get("members", []) if m.get("id") == pid and pid), None)


def find_by_name(data: dict, name: str) -> list[dict]:
    n = (name or "").strip().lower()
    return [m for m in data.get("members", []) if (m.get("name") or "").strip().lower() == n]


def agreed(user: dict, carer_id) -> bool:
    """Did this person agree to share with this carer?"""
    cid = norm_id(carer_id)
    if not cid or cid not in [norm_id(c) for c in user.get("carers", [])]:
        return False
    raw = user.get("consent")
    if isinstance(raw, list):
        return cid in [norm_id(c) for c in raw]
    return raw is True  # older files: one yes or no for all linked carers


def carers_of(data: dict, person) -> list[dict]:
    """Carers who may hear about this person: linked, and the person agreed to that carer."""
    me = member(data, person)
    if not me or me.get("role") != "user":
        return []
    out = []
    for cid in me.get("carers", []):
        if not agreed(me, cid):
            continue
        c = member(data, cid)
        if c and c.get("role") == "carer" and c["id"] != me["id"]:
            out.append(c)
    return out


def looked_after_by(data: dict, carer) -> list[dict]:
    """People this carer may see: they're linked to the carer and agreed to share."""
    cid = norm_id(carer)
    c = member(data, cid)
    if not c or c.get("role") != "carer":
        return []
    return [m for m in data.get("members", [])
            if m.get("role") == "user" and agreed(m, cid)]


def lookup(data: dict | None, person) -> dict:
    """Who is this person, and who should hear about their scams?"""
    if not data:
        return {"in_family": False, "reason": "no family.json"}
    me = member(data, person)
    if not me:
        return {"in_family": False}
    carers = carers_of(data, me["id"])
    out = {
        "in_family": True,
        "name": me.get("name"),
        "role": me.get("role"),
        "consent": bool(carers) if me.get("role") == "user" else None,
        "carers": [{"name": c.get("name"), "to": "telegram:" + c["id"]} for c in carers],
        "looks_after": [{"name": u.get("name")} for u in looked_after_by(data, me["id"])],
        "rule": "Carers get only the person's name, the scam type and a next step. Never the message, "
                "links, numbers or amounts.",
    }
    # Older skill text reads these two names.
    out["share_alerts"] = bool(carers)
    out["guardians"] = out["carers"]
    return out


def alert(data: dict | None, person, verdict: str, playbook: str | None = None,
          acted: bool | None = None, channel: str = "chat") -> dict:
    """The exact heads-ups to send to carers for one check. Empty when none are due.

    A red verdict alerts every carer. If the person says they already tapped, paid or
    replied, the carer gets a second, urgent message. Amber and green never alert: they
    show up in the carer's summary instead.
    """
    if not data or verdict != "red":
        return {"send": [], "why": "only likely scams (red) alert carers"}
    me = member(data, person)
    if not me:
        return {"send": [], "why": "this person isn't set up in ScamShell"}
    carers = carers_of(data, me["id"])
    if not carers:
        why = ("they haven't agreed to share" if me.get("role") == "user" and me.get("carers")
               else "nobody is linked as their carer")
        return {"send": [], "why": why}
    name = me.get("name") or "Someone you look after"
    what = plain(playbook)
    where = "in their email" if channel == "email" else "that they sent me to check"
    if acted:
        text = (f"🚨 ScamShell: {name} says they already acted on {what}. {ACTED_STEP}")
    else:
        step = CARER_STEP.get(playbook or "", DEFAULT_STEP)
        text = f"🛡️ ScamShell heads-up: I caught {what} {where} for {name}. {step}"
    return {"send": [{"to": "telegram:" + c["id"], "carer": c.get("name"), "text": text} for c in carers]}


def can_see(data: dict | None, asker, about=None) -> dict:
    """Access check for summaries. Returns the people the asker may see, or why not.

    A user may see only themselves. A carer may see only linked people who agreed to share.
    `about` is a name or an id; leave it out to get everyone the asker may see.
    """
    if not data:
        return {"allowed": False, "why": "no carers are set up yet"}
    me = member(data, asker)
    if not me:
        return {"allowed": False, "why": "you're not set up as a carer in this ScamShell"}
    if me["role"] == "user":
        pool = [me]
    else:
        pool = looked_after_by(data, me["id"])
        if not pool:
            return {"allowed": False, "why": "nobody has shared their checks with you yet"}
    if about:
        a = str(about).strip().lower()
        if a in ("me", "myself", "i"):
            pick = [m for m in pool if m["id"] == me["id"]]
        else:
            pick = [m for m in pool if m["id"] == norm_id(a) or (m.get("name") or "").strip().lower() == a]
        if not pick:
            return {"allowed": False, "why": "you can only see people who are linked to you and agreed to share"}
        pool = pick
    return {"allowed": True, "people": [{"name": m.get("name"), "id": m["id"]} for m in pool]}
