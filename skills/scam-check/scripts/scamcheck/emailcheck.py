"""Checks that only make sense for a full email (.eml or Gmail 'raw' format).

Reads headers and the HTML body. Nothing is fetched: links are only collected.
"""
from __future__ import annotations

import email
import email.policy
import re
from dataclasses import dataclass, field
from email.utils import parseaddr
from html.parser import HTMLParser

from .brands import BRANDS
from .domains import registrable_domain, _matches_official

FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "yahoo.com.au", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com",
    "gmx.com", "mail.com", "yandex.com", "zoho.com", "bigpond.com", "optusnet.com.au",
}


@dataclass
class EmailParts:
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    subject: str = ""
    text: str = ""
    visible_text: str = ""
    hidden_text: str = ""
    links: list[dict] = field(default_factory=list)  # {"href":..., "text":...}
    auth: dict = field(default_factory=dict)  # spf/dkim/dmarc -> pass/fail/...
    attachments: list[str] = field(default_factory=list)


class _HTMLScan(HTMLParser):
    """Collects visible text, text hidden with CSS tricks, and link text vs target."""

    HIDE_RE = re.compile(
        r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\b|"
        r"opacity\s*:\s*0(?:\.0+)?\b|color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)|"
        r"max-height\s*:\s*0|height\s*:\s*0(?:px)?\b|width\s*:\s*0(?:px)?\b)",
        re.I,
    )
    VOID = {"br", "img", "hr", "meta", "link", "input", "area", "base", "col", "source", "wbr"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[bool] = []  # hidden flag per open element
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.links: list[dict] = []
        self._a: dict | None = None
        self._skip = 0

    def _hidden_now(self) -> bool:
        return any(self.stack)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        style = a.get("style", "") or ""
        hid = bool(self.HIDE_RE.search(style)) or "hidden" in a or (a.get("aria-hidden") == "true" and tag != "img")
        if tag not in self.VOID:
            self.stack.append(hid)
        if tag == "a" and a.get("href"):
            self._a = {"href": a.get("href"), "text": ""}

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title") and self._skip:
            self._skip -= 1
        if tag == "a" and self._a is not None:
            self._a["text"] = self._a["text"].strip()
            self.links.append(self._a)
            self._a = None
        if tag not in self.VOID and self.stack:
            self.stack.pop()

    def handle_data(self, data):
        if self._skip:
            return
        if self._a is not None:
            self._a["text"] += data
        (self.hidden if self._hidden_now() else self.visible).append(data)


def _addr_domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def parse_email(raw: str | bytes) -> EmailParts:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    p = EmailParts()
    p.from_name, p.from_addr = parseaddr(str(msg.get("From", "")))
    p.reply_to = parseaddr(str(msg.get("Reply-To", "")))[1]
    p.return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    p.subject = str(msg.get("Subject", ""))

    auth_headers = " ".join(str(h) for h in msg.get_all("Authentication-Results", []) or [])
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", auth_headers, re.I)
        if m:
            p.auth[mech] = m.group(1).lower()

    plain_parts: list[str] = []
    html_parts: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = part.get_content_disposition()
        if disp == "attachment" or (disp == "inline" and part.get_filename()):
            p.attachments.append(part.get_filename() or "unnamed")
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            content = part.get_payload(decode=True) or b""
            content = content.decode("utf-8", errors="replace") if isinstance(content, bytes) else str(content)
        if ctype == "text/plain":
            plain_parts.append(str(content))
        elif ctype == "text/html":
            html_parts.append(str(content))

    if html_parts:
        scan = _HTMLScan()
        for h in html_parts:
            scan.feed(h)
        p.visible_text = re.sub(r"\s+", " ", " ".join(scan.visible)).strip()
        p.hidden_text = re.sub(r"\s+", " ", " ".join(scan.hidden)).strip()
        p.links = scan.links
    plain = "\n".join(plain_parts).strip()
    p.text = plain or p.visible_text
    if not p.visible_text:
        p.visible_text = plain
    return p


def email_findings(p: EmailParts) -> list[dict]:
    out: list[dict] = []

    def add(fid, sev, detail, evidence="", hard=False, playbook=None):
        out.append({"id": fid, "severity": sev, "detail": detail, "evidence": evidence, "hard": hard, "playbook": playbook})

    from_dom = _addr_domain(p.from_addr)
    from_reg = registrable_domain(from_dom) if from_dom else ""

    # Display name claims a brand that the sending address doesn't belong to.
    name_l = (p.from_name or "").lower()
    for key, brand in BRANDS.items():
        names = [brand["name"].lower(), *brand.get("aliases", [])]
        if len(key) >= 4:
            names.append(key)
        if any(re.search(rf"\b{re.escape(n)}\b", name_l) for n in names if n):
            if from_dom and not _matches_official(from_reg, from_dom):
                where = "a free email account" if from_reg in FREE_MAIL else from_reg
                add("display_name_spoof", "high",
                    f"It's signed '{p.from_name}' but was sent from {where}, not {brand['name']}.",
                    f"{p.from_name} <{p.from_addr}>", playbook="brand-impersonation")
            break

    if p.reply_to and from_dom:
        rt_reg = registrable_domain(_addr_domain(p.reply_to))
        if rt_reg and rt_reg != from_reg:
            add("reply_to_mismatch", "medium",
                f"Replies would go to a different address ({p.reply_to}) than the sender's.", p.reply_to)

    fails = [k.upper() for k, v in p.auth.items() if v in ("fail", "softfail", "permerror")]
    if fails:
        add("auth_failed", "high",
            f"Email security checks failed ({', '.join(fails)}), so the sender may be faking who they are.",
            ", ".join(f"{k}={v}" for k, v in p.auth.items()))

    if p.hidden_text and len(p.hidden_text) >= 20:
        # Newsletters often hide a short preview line, so on its own this is weak.
        # Hidden text that gives orders is caught separately as an AI-injection attack.
        add("hidden_text", "low",
            "The email contains hidden text that you can't see but a computer can read.",
            p.hidden_text[:140])

    for link in p.links:
        text = (link.get("text") or "").strip().lower()
        href = (link.get("href") or "").strip()
        m = re.search(r"((?:[a-z0-9-]+\.)+[a-z]{2,})", text)
        if m and href.lower().startswith("http"):
            shown = registrable_domain(m.group(1))
            from urllib.parse import urlsplit
            real_host = (urlsplit(href).hostname or "").lower()
            real = registrable_domain(real_host) if real_host else ""
            if shown and real and shown != real:
                add("link_text_mismatch", "high",
                    f"A link shows '{m.group(1)}' but really goes to {real}.",
                    f"{m.group(1)} -> {real}")
                break

    risky_ext = re.compile(r"(?i)\.(exe|scr|js|vbs|bat|cmd|msi|iso|img|html?|zip|rar|7z|apk|lnk|hta)$")
    for name in p.attachments:
        if risky_ext.search(name):
            add("risky_attachment", "high", f"It has an attachment ('{name}') of a type often used to install malware or fake login pages.", name)
            break

    return out
