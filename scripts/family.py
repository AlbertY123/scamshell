#!/usr/bin/env python3
"""Manage the Family Circle: carers and the people they look after.

  python3 scripts/family.py list
  python3 scripts/family.py add --name Alex --id 111111111 --role carer
  python3 scripts/family.py add --name Mum --id 222222222 --role user --carer 111111111 --consent true
  python3 scripts/family.py link --carer 111111111 --user 222222222 --consent true
  python3 scripts/family.py unlink --carer 111111111 --user 222222222
  python3 scripts/family.py consent --user 222222222 --value false            (all their carers)
  python3 scripts/family.py consent --user 222222222 --carer 111111111 --value true
  python3 scripts/family.py owner --id 111111111
  python3 scripts/family.py remove --id 222222222
  openclaw pairing list telegram --json | python3 scripts/family.py pairing-id --code ABC123

The list lives in ~/.scamshell/workspace/family.json, with a copy for Inbox Guard. Both are
mounted read-only into the sandboxes, so a scam message can never make itself a carer.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "skills", "scam-check", "scripts"))

from scamcheck import circle  # noqa: E402

HOME = os.environ.get("SCAMSHELL_HOME") or os.path.join(os.path.expanduser("~"), ".scamshell")
PATH = os.environ.get("SCAMSHELL_FAMILY") or os.path.join(HOME, "workspace", "family.json")


def mirrors() -> list[str]:
    """Inbox Guard reads its own copy, so it can tell carers about risky email too."""
    if os.environ.get("SCAMSHELL_FAMILY"):
        return []
    inbox = os.path.join(HOME, "workspace-inbox")
    return [os.path.join(inbox, "family.json")] if os.path.isdir(inbox) else []


def load() -> dict:
    return circle.load(PATH) or circle.empty()


def save(data: dict) -> None:
    for path in [PATH, *mirrors()]:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)


def clean_id(raw: str) -> str:
    uid = circle.norm_id(raw)
    if not uid.isdigit():
        raise SystemExit("The Telegram user id should be numbers only.")
    return uid


def describe(data: dict) -> list[str]:
    lines = []
    owner = data.get("owner")
    for m in data.get("members", []):
        you = " (this ScamShell's owner)" if m["id"] == owner else ""
        if m["role"] == "carer":
            people = [u.get("name") for u in data["members"]
                      if u.get("role") == "user" and m["id"] in u.get("carers", [])]
            looks = ", looks after " + ", ".join(people) if people else ", not linked to anyone yet"
            lines.append(f"🧑‍🤝‍🧑 {m.get('name')}: carer{looks}{you}   [telegram {m['id']}]")
        else:
            def nm(c):
                return (circle.member(data, c) or {}).get("name") or c
            yes = [nm(c) for c in m.get("carers", []) if circle.agreed(m, c)]
            no = [nm(c) for c in m.get("carers", []) if not circle.agreed(m, c)]
            parts = []
            if yes:
                parts.append("shares alerts and summaries with " + ", ".join(yes))
            if no:
                parts.append("linked to " + ", ".join(no) + " without their OK, so they get nothing")
            share = "; ".join(parts) or "no carer linked"
            lines.append(f"🛡️ {m.get('name')}: protected, {share}{you}   [telegram {m['id']}]")
    return lines


def upsert(data: dict, uid: str, name: str | None, role: str) -> dict:
    m = circle.member(data, uid)
    if m is None:
        m = {"name": (name or "").strip() or "Someone", "id": uid, "role": role}
        data["members"].append(m)
    else:
        if name:
            m["name"] = name.strip()
        m["role"] = role
    if role == "user":
        m.setdefault("carers", [])
        m.setdefault("consent", [])
    else:
        m.pop("carers", None)
        m.pop("consent", None)
    return m


def set_consent(user: dict, carers: list[str], value: bool) -> None:
    ok = [c for c in user.get("consent", []) if c in user["carers"]]
    for c in carers:
        if value and c in user["carers"] and c not in ok:
            ok.append(c)
        if not value and c in ok:
            ok.remove(c)
    user["consent"] = ok


def pairing_id(code: str, raw: str) -> str | None:
    """Find the Telegram id behind a pairing code in `openclaw pairing list --json` output."""
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    reqs = data.get("requests", []) if isinstance(data, dict) else data
    want = code.strip().upper()
    for r in reqs or []:
        if isinstance(r, dict) and str(r.get("code", "")).strip().upper() == want:
            rid = circle.norm_id(r.get("id") or r.get("senderId") or "")
            return rid if rid.isdigit() else None
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sub.add_parser("json")
    a_add = sub.add_parser("add")
    a_add.add_argument("--name", required=True)
    a_add.add_argument("--id", required=True)
    a_add.add_argument("--role", choices=["carer", "user", "guardian", "protected"], default="user")
    a_add.add_argument("--carer", action="append", default=[], help="link this carer (repeatable)")
    a_add.add_argument("--consent", choices=["true", "false"])
    a_add.add_argument("--share", choices=["true", "false"], help="older name for --consent")
    a_link = sub.add_parser("link")
    a_link.add_argument("--carer", required=True)
    a_link.add_argument("--user", required=True)
    a_link.add_argument("--consent", choices=["true", "false"])
    a_unlink = sub.add_parser("unlink")
    a_unlink.add_argument("--carer", required=True)
    a_unlink.add_argument("--user", required=True)
    a_con = sub.add_parser("consent")
    a_con.add_argument("--user", required=True)
    a_con.add_argument("--carer", help="only this carer (default: all their carers)")
    a_con.add_argument("--value", choices=["true", "false"], required=True)
    a_own = sub.add_parser("owner")
    a_own.add_argument("--id", required=True)
    a_rm = sub.add_parser("remove")
    a_rm.add_argument("--id", required=True)
    a_pid = sub.add_parser("pairing-id")
    a_pid.add_argument("--code", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "pairing-id":
        uid = pairing_id(a.code, sys.stdin.read())
        if not uid:
            return 1
        print(uid)
        return 0

    data = load()
    if a.cmd == "list":
        lines = describe(data)
        print("\n".join(lines) if lines else "Nobody yet. Add someone with: ./scamshell family add")
        return 0
    if a.cmd == "json":
        print(json.dumps(data, ensure_ascii=False))
        return 0

    if a.cmd == "add":
        role = {"guardian": "carer", "protected": "user"}.get(a.role, a.role)
        uid = clean_id(a.id)
        m = upsert(data, uid, a.name, role)
        if role == "user":
            given = []
            for c in a.carer:
                cid = clean_id(c)
                if cid != uid and cid not in m["carers"]:
                    m["carers"].append(cid)
                if cid != uid:
                    given.append(cid)
            consent = a.consent or a.share
            if consent is not None:
                set_consent(m, given or list(m["carers"]), consent == "true")
    elif a.cmd == "link":
        cid, uid = clean_id(a.carer), clean_id(a.user)
        if cid == uid:
            raise SystemExit("Someone can't be their own carer.")
        c, u = circle.member(data, cid), circle.member(data, uid)
        if not c or c["role"] != "carer":
            raise SystemExit(f"{cid} isn't a carer yet. Add them first with --role carer.")
        if not u or u["role"] != "user":
            raise SystemExit(f"{uid} isn't a protected person yet. Add them first with --role user.")
        if cid not in u["carers"]:
            u["carers"].append(cid)
        if a.consent is not None:
            set_consent(u, [cid], a.consent == "true")
    elif a.cmd == "unlink":
        u = circle.member(data, clean_id(a.user))
        if u and u.get("role") == "user":
            u["carers"] = [c for c in u["carers"] if c != clean_id(a.carer)]
            u["consent"] = [c for c in u.get("consent", []) if c in u["carers"]]
    elif a.cmd == "consent":
        u = circle.member(data, clean_id(a.user))
        if not u or u["role"] != "user":
            raise SystemExit("That person isn't set up as a user (someone a carer looks after).")
        set_consent(u, [clean_id(a.carer)] if a.carer else list(u["carers"]), a.value == "true")
    elif a.cmd == "owner":
        data["owner"] = clean_id(a.id)
    elif a.cmd == "remove":
        uid = clean_id(a.id)
        data["members"] = [m for m in data["members"] if m["id"] != uid]
        for m in data["members"]:
            if m.get("role") == "user":
                m["carers"] = [c for c in m.get("carers", []) if c != uid]
                m["consent"] = [c for c in m.get("consent", []) if c != uid]
        if data.get("owner") == uid:
            data.pop("owner")
    save(data)
    print(json.dumps({"saved": PATH, "members": len(data["members"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
