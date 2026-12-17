"""Pull links, email addresses, phone numbers and money amounts out of a message.

Nothing here touches the network. Links are only parsed, never visited.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

# Full URLs with a scheme, or "www." links.
_URL_RE = re.compile(
    r"""(?ix)
    \b(
      (?:https?://|hxxps?://|www\.)          # scheme or www
      [^\s<>"'(){}\[\]]+                     # rest of the link
    )""",
)

# Bare domains with a path or a known TLD, e.g. "auspost-redeliver.top/AU123".
_BARE_DOMAIN_RE = re.compile(
    r"""(?ix)
    (?<![@\w.-])
    (
      (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+
      (?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})
      (?:/[^\s<>"'(){}\[\]]*)?
    )
    (?![\w@-])""",
)

_EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b")

# Phone numbers: international or local formats with at least 8 digits.
_PHONE_RE = re.compile(r"(?<![\w/])(\+?\d[\d\s().-]{7,}\d)(?![\w/])")

_MONEY_RE = re.compile(
    r"(?i)(?:(?:A|AU|US|NZ|C|CA)?\$|£|€|USD|AUD|GBP|EUR)\s?\d[\d,]*(?:\.\d{1,2})?"
)

# File extensions that look like TLDs but are usually file names.
_NOT_DOMAINS = {
    "pdf", "jpg", "jpeg", "png", "gif", "doc", "docx", "xls", "xlsx", "txt",
    "zip", "exe", "html", "htm", "php", "js", "css", "py", "md", "eml",
}

# TLDs we accept for bare (scheme-less) domains, to avoid matching "e.g" or "Mr.Smith".
_COMMON_TLDS = {
    "com", "net", "org", "info", "biz", "co", "io", "ai", "app", "dev", "me", "us", "uk",
    "au", "nz", "ca", "de", "fr", "es", "it", "nl", "ru", "cn", "in", "top", "xyz", "online",
    "site", "shop", "store", "club", "live", "click", "link", "icu", "vip", "buzz", "cc",
    "tk", "ml", "ga", "cf", "gq", "pw", "ws", "su", "today", "support", "help", "page",
    "life", "world", "fun", "win", "bid", "loan", "work", "gov", "edu", "mobi", "ly",
    "gl", "to", "sh", "example", "test", "invalid", "cyou", "rest", "sbs", "cfd", "lol",
    "best", "monster", "quest", "bond", "hair", "beauty", "tokyo", "asia", "eu", "id", "ph",
    "vn", "br", "mx", "za", "sg", "hk", "my", "tw", "kr", "jp", "be", "ch", "at", "se",
    "no", "dk", "fi", "pl", "pt", "ie", "gr", "tr", "ro", "hu", "cz",
}


@dataclass
class Extracted:
    urls: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    amounts: list[str] = field(default_factory=list)


def _clean_url(u: str) -> str:
    u = u.strip().rstrip(".,;:!?)]}>'\"")
    # Defanged links like hxxps://evil[.]com
    u = re.sub(r"(?i)^hxxp", "http", u).replace("[.]", ".").replace("(.)", ".")
    return u


def _normalise_url(u: str) -> str:
    # A bare "example.com" has no scheme, so we don't know if it's secure; assume https
    # so the "not secure" finding only fires on links that really say http://.
    if not re.match(r"(?i)^[a-z][a-z0-9+.-]*://", u):
        u = "https://" + u
    return u


def extract(text: str, extra_urls: list[str] | None = None) -> Extracted:
    out = Extracted()
    seen: set[str] = set()

    def add_url(raw: str) -> None:
        u = _normalise_url(_clean_url(raw))
        try:
            host = (urlsplit(u).hostname or "").lower()
        except ValueError:
            return
        if not host or "." not in host:
            return
        key = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", u).lower().rstrip("/")
        if key not in seen:
            seen.add(key)
            out.urls.append(u)

    for raw in extra_urls or []:
        add_url(raw)

    defanged = text.replace("[.]", ".").replace("(.)", ".")
    for m in _URL_RE.finditer(defanged):
        add_url(m.group(1))

    # Bare domains: skip anything that is part of an email address or already captured.
    email_spans = [m.span() for m in _EMAIL_RE.finditer(defanged)]
    url_spans = [m.span() for m in _URL_RE.finditer(defanged)]
    for m in _BARE_DOMAIN_RE.finditer(defanged):
        s, e = m.span()
        if any(a <= s < b for a, b in email_spans + url_spans):
            continue
        cand = m.group(1)
        host = cand.split("/", 1)[0].lower()
        tld = host.rsplit(".", 1)[-1]
        if tld in _NOT_DOMAINS:
            continue
        if not (tld in _COMMON_TLDS or tld.startswith("xn--")):
            continue
        # Skip things like "e.g" or initials
        if len(host.replace(".", "")) < 4:
            continue
        add_url(cand)

    for m in _EMAIL_RE.finditer(text):
        e = m.group(0).lower()
        if e not in out.emails:
            out.emails.append(e)

    for m in _PHONE_RE.finditer(text):
        p = m.group(1).strip()
        digits = re.sub(r"\D", "", p)
        if 8 <= len(digits) <= 15 and p not in out.phones:
            # Skip things that look like dates, times or tracking numbers with letters nearby
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", p):
                continue
            out.phones.append(p)

    for m in _MONEY_RE.finditer(text):
        a = m.group(0)
        if a not in out.amounts:
            out.amounts.append(a)

    return out
