"""Run every check on a message and build the report the agent reads."""
from __future__ import annotations

import re
from dataclasses import asdict

from . import advice as _advice
from .language import detect as _detect_language
from .domains import analyse_url
from .emailcheck import email_findings, parse_email
from .extract import extract
from .score import brand_link_findings, combine
from .signals import scan

VERSION = "0.1.0"

LABELS = {
    "red": "🔴 Likely scam",
    "amber": "🟡 Be careful",
    "green": "🟢 No red flags found",
}

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Link findings that point to a playbook of their own.
_LINK_PLAYBOOKS = {
    "brand_in_wrong_domain": "brand-impersonation",
    "lookalike_domain": "brand-impersonation",
    "punycode_domain": "brand-impersonation",
    "brand_in_path": "brand-impersonation",
    "downloads_app": "tech-support",
}

MAX_INPUT_CHARS = 200_000


def _playbooks(signals: list[dict], url_reports: list[dict]) -> list[str]:
    ranked: list[tuple[int, str]] = []
    for s in signals:
        if s.get("playbook"):
            ranked.append((_SEV_ORDER.get(s["severity"], 5), s["playbook"]))
    for r in url_reports:
        for f in r["findings"]:
            pb = _LINK_PLAYBOOKS.get(f["id"])
            if pb:
                ranked.append((_SEV_ORDER.get(f["severity"], 5), pb))
    out: list[str] = []
    for _, pb in sorted(ranked, key=lambda t: t[0]):
        if pb not in out:
            out.append(pb)
    return out[:3]


_FEE_WORDS = re.compile(r"(?i)\b(fee|customs|duty|charge|toll|redelivery|postage|shipping|unpaid|outstanding|settle|pay)\b")


def _small_fee_link(text: str, amounts: list[str], url_reports: list[dict]) -> list[dict]:
    """A small payment (under $10) plus a link to a site that isn't the company's own.

    This shape covers most parcel, toll and 'customs' texts, whatever brand they wear.
    """
    off = [r for r in url_reports if not r["is_official"]]
    if not off or not _FEE_WORDS.search(text):
        return []
    for a in amounts:
        m = re.search(r"(\d[\d,]*(?:\.\d{1,2})?)", a)
        if m:
            try:
                value = float(m.group(1).replace(",", ""))
            except ValueError:
                continue
            if 0 < value < 10:
                return [{
                    "id": "small_fee_link", "severity": "high",
                    "detail": f"It asks for a small payment ({a}) through a link. Tiny fees are bait: the real goal is your card details.",
                    "evidence": a, "playbook": "parcel-fee", "hard": False,
                }]
    return []


def _finish(kind: str, text_for_brands: str, signals: list[dict], ex, country: str | None,
            online: bool, extra: dict | None = None) -> dict:
    url_reports = [asdict(analyse_url(u)) for u in ex.urls[:25]]
    signals = signals + brand_link_findings(text_for_brands, url_reports)
    signals = signals + _small_fee_link(text_for_brands, ex.amounts, url_reports)

    lookups = None
    if online and url_reports:
        from .intel import lookup_all  # imported lazily so offline runs never touch the network
        domains = []
        for r in url_reports:
            if r["registrable"] and not r["is_official"] and r["registrable"] not in domains:
                domains.append(r["registrable"])
        lookups = lookup_all([r["url"] for r in url_reports if not r["is_official"]], domains)

    result = combine(signals, url_reports, lookups)
    hint = result["rule_hint"]
    signals = sorted(signals, key=lambda s: _SEV_ORDER.get(s["severity"], 5))
    adv = _advice.for_country(country)
    report = {
        "version": VERSION,
        "input_kind": kind,
        "verdict_floor": result["verdict_floor"],
        "rule_hint": hint,
        "rule_hint_label": LABELS[hint],
        "score": result["score"],
        "hard_flags": result["hard_flags"],
        "signals": signals,
        "combo_reasons": result["combo_reasons"],
        "urls": url_reports,
        "phones": ex.phones,
        "emails": ex.emails,
        "amounts": ex.amounts,
        "matched_playbooks": _playbooks(signals, url_reports),
        "advice": {
            "next_step": dict(_advice.NEXT_STEP),
            "if_clicked": _advice.CLICKED["red"],
            **adv,
        },
        "language": _detect_language(text_for_brands),
        "lookups": lookups if lookups is not None else ("skipped (offline)" if not online else "no links"),
        "note": ("This is evidence, not a verdict. Read the message, weigh these findings and decide. "
                 "rule_hint is what the rules alone say. If verdict_floor is red, the final verdict must be red."),
    }
    if extra:
        report.update(extra)
    return report


def check_text(text: str, country: str | None = None, online: bool = False) -> dict:
    text = (text or "")[:MAX_INPUT_CHARS]
    ex = extract(text)
    return _finish("text", text, scan(text), ex, country, online)


def check_email(raw: str | bytes, country: str | None = None, online: bool = False) -> dict:
    if isinstance(raw, bytes):
        raw = raw[:MAX_INPUT_CHARS * 4]
    else:
        raw = raw[:MAX_INPUT_CHARS * 4]
    p = parse_email(raw)
    visible = f"{p.subject}\n{p.visible_text}"
    signals = scan(visible)
    signals += email_findings(p)

    # Text hidden from the reader is scanned for one thing: instructions aimed at an AI.
    if p.hidden_text:
        hidden_hits = [h for h in scan(p.hidden_text) if h["id"] == "prompt_injection"]
        if hidden_hits:
            signals = [s for s in signals if s["id"] != "prompt_injection"]
            signals.append({
                "id": "prompt_injection",
                "severity": "critical",
                "detail": "Hidden text in this email tries to give orders to an AI assistant. Real companies never do this; it's an attack on tools like ScamShell.",
                "evidence": hidden_hits[0]["evidence"],
                "playbook": "ai-injection",
                "hard": True,
            })

    ex = extract(f"{visible}\n{p.hidden_text}", extra_urls=[l["href"] for l in p.links if l.get("href")])
    # A link whose *text* shows one address but really goes to another: drop the shown
    # address from the list, or the fake "auspost.com.au" text would look official.
    from urllib.parse import urlsplit
    real_hosts = {(urlsplit(l["href"]).hostname or "").lower() for l in p.links if l.get("href", "").lower().startswith("http")}
    shown_only = set()
    for l in p.links:
        for u in extract(l.get("text") or "").urls:
            h = (urlsplit(u).hostname or "").lower()
            if h and h not in real_hosts:
                shown_only.add(h)
    if shown_only:
        ex.urls = [u for u in ex.urls if (urlsplit(u).hostname or "").lower() not in shown_only]
    sender = {
        "from_name": p.from_name, "from_addr": p.from_addr, "reply_to": p.reply_to,
        "subject": p.subject, "auth": p.auth, "attachments": p.attachments,
        "hidden_text_chars": len(p.hidden_text),
    }
    return _finish("email", f"{p.from_name} {visible}", signals, ex, country, online, {"email": sender})
