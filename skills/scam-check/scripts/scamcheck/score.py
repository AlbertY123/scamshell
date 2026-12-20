"""Turn the separate checks into evidence for the agent.

The checker does not make the verdict. The AI agent does, after reading the whole
message and asking follow-up questions where needed. This module gives it two things:

* ``rule_hint``: what the rules alone would say (red, amber or green). It is a hint the
  agent weighs, and the baseline the eval compares the agent against.
* ``verdict_floor``: ``red`` only when there is hard evidence (a known-malicious link,
  a request for a one-time code, gift cards, a "safe account", remote access, or text
  aimed at an AI). The agent may never give a lower verdict than a red floor, so a
  prompt-injected or over-trusting model can't talk a known scam down. Otherwise the
  floor is ``none`` and the agent decides.
"""
from __future__ import annotations

import re

from .brands import BRANDS, SHORT_BRANDS_NEED_EXACT

SEVERITY_POINTS = {"info": 0, "low": 5, "medium": 12, "high": 25, "critical": 45}

RED_AT = 60
AMBER_AT = 25

# Signals that only matter together. Each pair adds a bonus when both are present.
COMBOS: tuple[tuple[frozenset[str], int, str], ...] = (
    (frozenset({"urgency", "click_link_cta"}), 10, "It pairs a deadline with a link to tap, the core move of most phishing."),
    (frozenset({"threat", "click_link_cta"}), 10, "It threatens a penalty and gives a link to avoid it."),
    (frozenset({"keep_it_secret", "money_request_personal"}), 15, "It asks for money and asks you to keep it quiet."),
    (frozenset({"hi_mum", "money_request_personal"}), 25, "A 'new number' message that quickly asks for money is the classic Hi Mum scam."),
    (frozenset({"parcel_fee", "click_link_cta"}), 15, "A small parcel fee with a link to pay it is the most common delivery scam."),
    (frozenset({"toll_unpaid", "click_link_cta"}), 15, "An unpaid toll with a link to pay it is a very common text scam."),
    (frozenset({"verify_account", "click_link_cta"}), 10, "It asks you to 'verify' your account through a link."),
    (frozenset({"urgency", "url_shortener"}), 10, "It sets a deadline and hides where its link goes behind a shortener."),
    (frozenset({"prize", "url_shortener"}), 15, "It says you've won something and hides the link behind a shortener."),
    (frozenset({"prize", "click_link_cta"}), 10, "It says you've won something and asks you to tap a link to claim it."),
    (frozenset({"bank_fraud_team", "asks_for_code"}), 10, "It claims to be your bank and asks for a code, the most common way accounts are emptied."),
    (frozenset({"brand_mentioned_wrong_link", "click_link_cta"}), 10, "It names a company but its link goes somewhere else."),
)


def mentioned_brands(text: str) -> list[str]:
    """Brand keys named in the message text (by name, alias, or key)."""
    low = text.lower()
    found: list[str] = []
    for key, brand in BRANDS.items():
        names = {brand["name"].lower(), *[a.lower() for a in brand.get("aliases", [])]}
        if key in SHORT_BRANDS_NEED_EXACT:
            names.add(key)
        elif len(key) >= 4:
            names.add(key)
        for n in names:
            if n and re.search(rf"(?<![a-z0-9]){re.escape(n)}(?![a-z0-9])", low):
                found.append(key)
                break
    return found


def brand_link_findings(text: str, url_reports: list[dict]) -> list[dict]:
    """The message names a brand, has links, and none of the links belong to that brand."""
    brands = mentioned_brands(text)
    if not brands or not url_reports:
        return []
    out: list[dict] = []
    for key in brands:
        brand = BRANDS[key]
        official = set(brand["domains"])
        on_brand = [r for r in url_reports
                    if any(r["host"] == d or r["host"].endswith("." + d) for d in official)]
        off_brand = [r for r in url_reports if not r["is_official"]]
        if not on_brand and off_brand:
            out.append({
                "id": "brand_mentioned_wrong_link",
                "severity": "high",
                "detail": f"It says it's from {brand['name']}, but its link goes to {off_brand[0]['registrable'] or off_brand[0]['host']}, which isn't {brand['name']}'s website.",
                "evidence": off_brand[0]["url"][:120],
                "playbook": "brand-impersonation",
                "hard": False,
            })
            break
    return out


def combine(signals: list[dict], url_reports: list[dict], lookups: dict | None = None) -> dict:
    """Score everything and pick a verdict floor.

    signals: wording, email and brand findings (dicts with id/severity/hard).
    url_reports: DomainReport dicts (with their own findings).
    lookups: optional live reputation results.
    """
    points = 0
    reasons: list[str] = []
    hard_flags: list[str] = []

    seen_ids: set[str] = set()
    for s in signals:
        if s["id"] in seen_ids:
            continue
        seen_ids.add(s["id"])
        points += SEVERITY_POINTS.get(s["severity"], 0)
        if s.get("hard"):
            hard_flags.append(s["id"])

    # Link findings: count each finding id once across all links, so ten copies of
    # one link don't inflate the score.
    link_ids: set[str] = set()
    for rep in url_reports:
        for f in rep.get("findings", []):
            if f["id"] in link_ids:
                continue
            link_ids.add(f["id"])
            points += SEVERITY_POINTS.get(f["severity"], 0)

    all_ids = seen_ids | link_ids
    for need, bonus, why in COMBOS:
        if need <= all_ids:
            points += bonus
            reasons.append(why)

    # Live reputation: a known-bad link is decisive.
    if lookups:
        sb = lookups.get("safe_browsing") or {}
        if sb.get("status") == "ok" and sb.get("flagged"):
            hard_flags.append("known_bad_link_safe_browsing")
            reasons.append("Google Safe Browsing flags the root of a domain in this message.")
        for u, res in (lookups.get("urlhaus") or {}).items():
            if res.get("status") == "ok" and res.get("flagged"):
                points += 25  # A host can contain unrelated pages. This is not a page match.
                reasons.append("URLhaus reports active malware on this domain. The exact page was not checked.")
                break
        for d, res in (lookups.get("domain_age") or {}).items():
            age = res.get("age_days")
            if res.get("status") == "ok" and isinstance(age, int):
                if age < 30:
                    points += 25
                    reasons.append(f"The website {d} was registered only {age} days ago.")
                elif age < 180:
                    points += 10
                    reasons.append(f"The website {d} is less than six months old ({age} days).")

    score = min(100, points)
    if hard_flags or score >= RED_AT:
        hint = "red"
    elif score >= AMBER_AT:
        hint = "amber"
    else:
        hint = "green"
    return {
        "score": score,
        "rule_hint": hint,
        "verdict_floor": "red" if hard_flags else "none",
        "hard_flags": sorted(set(hard_flags)),
        "combo_reasons": reasons,
    }
