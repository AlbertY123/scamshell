"""Offline analysis of a link: who really owns it, and does it pretend to be someone else?

None of this visits the link. It only reads the text of the address.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit, unquote

from .brands import BRANDS, SHORT_BRANDS_NEED_EXACT, all_official_domains

# Second-level public suffixes we care about (a tiny subset of the Public Suffix List).
_MULTI_PART_SUFFIXES = {
    "com.au", "net.au", "org.au", "gov.au", "edu.au", "asn.au", "id.au",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
    "co.nz", "org.nz", "govt.nz", "net.nz", "ac.nz",
    "com.br", "com.mx", "com.sg", "com.hk", "com.my", "com.ph", "com.cn", "com.tw",
    "co.jp", "co.kr", "co.za", "co.in", "co.id",
    "gc.ca", "qc.ca", "on.ca",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "v.gd", "lnkd.in",
    "bl.ink", "short.io", "qrco.de", "urlz.fr", "shorturl.asia", "x.gd", "tr.ee",
}

# TLDs heavily abused for scams (Spamhaus / Interisle reports). Weak signal on its own.
HIGH_RISK_TLDS = {
    "top", "xyz", "icu", "click", "link", "buzz", "vip", "cyou", "rest", "sbs", "cfd",
    "lol", "monster", "quest", "bond", "tk", "ml", "ga", "cf", "gq", "pw", "su", "work",
    "loan", "win", "bid", "shop", "online", "site", "live", "support", "help", "cc", "ws",
}

# Free hosting / site builders often used for phishing pages.
FREE_HOSTING = {
    "weebly.com", "wixsite.com", "web.app", "firebaseapp.com", "pages.dev", "netlify.app",
    "vercel.app", "github.io", "glitch.me", "000webhostapp.com", "blogspot.com",
    "sites.google.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev",
    "framer.app", "godaddysites.com", "square.site", "webflow.io", "repl.co",
}

# Legitimate sites whose names happen to start with a brand word.
BENIGN_LOOKALIKES = {"linktr.ee", "applebees.com", "upsplash.com", "chaseoutdoors.com"}

# Letters that look alike, mapped to their plain Latin twin.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ԁ": "d", "ɡ": "g", "ո": "n", "ս": "u", "ⅼ": "l", "ı": "i", "ӏ": "l",
    "0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a",
})


@dataclass
class DomainReport:
    url: str
    host: str
    registrable: str
    tld: str
    findings: list[dict] = field(default_factory=list)
    impersonates: str | None = None
    is_official: bool = False

    def add(self, fid: str, severity: str, detail: str) -> None:
        self.findings.append({"id": fid, "severity": severity, "detail": detail})


def registrable_domain(host: str) -> str:
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _skeleton(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).lower().translate(_CONFUSABLES)
    s = s.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z]", "", s)


def _decode_idn(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def _matches_official(registrable: str, host: str) -> str | None:
    for key, brand in BRANDS.items():
        for d in brand["domains"]:
            if host == d or host.endswith("." + d) or registrable == d:
                return key
    return None


def analyse_url(url: str) -> DomainReport:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        host, parts = "", None
    rep = DomainReport(url=url, host=host, registrable=registrable_domain(host) if host else "", tld=host.rsplit(".", 1)[-1] if host else "")
    if not host:
        rep.add("unparseable_url", "medium", "The link is malformed, which is common in scam messages.")
        return rep

    # Raw IP address instead of a name
    try:
        ipaddress.ip_address(host)
        rep.add("ip_address_link", "high", "The link uses a bare number address instead of a company website name.")
        return rep
    except ValueError:
        pass

    official = _matches_official(rep.registrable, host)
    if official:
        rep.is_official = True
        rep.impersonates = None
        # Still flag official free-redirect tricks like google.com/url?q=
        if parts and re.search(r"(?i)(?:^|[?&])(url|q|redirect|u|target|dest)=https?", parts.query or ""):
            rep.add("open_redirect", "medium", "The link passes through a redirect to another website.")
        return rep

    if rep.registrable in URL_SHORTENERS:
        rep.add("url_shortener", "medium", f"{rep.registrable} is a link shortener that hides where the link really goes.")

    if any(rep.registrable == d or host.endswith("." + d) for d in FREE_HOSTING):
        rep.add("free_hosting", "medium", "The page is on a free website builder, which real companies rarely use for payments or logins.")

    if rep.tld in HIGH_RISK_TLDS:
        rep.add("high_risk_tld", "low", f".{rep.tld} addresses are cheap and heavily used by scammers.")

    if rep.tld in {"example", "test", "invalid"}:
        rep.add("reserved_test_domain", "info", "This is a reserved test address (used in ScamShell's made-up samples).")

    # Punycode / non-Latin letters
    if "xn--" in host or any(ord(ch) > 127 for ch in host):
        decoded = _decode_idn(host)
        rep.add("punycode_domain", "high", f"The address uses look-alike foreign letters (it really reads '{decoded}').")

    if parts and "@" in (parts.netloc or ""):
        rep.add("userinfo_trick", "high", "The link has an '@' before the real address, a classic trick to hide where it goes.")

    if host.count(".") >= 4:
        rep.add("many_subdomains", "low", "The address has an unusually long chain of parts, often used to bury the real site name.")

    if host.count("-") >= 3:
        rep.add("many_hyphens", "low", "The address has many hyphens, common in throwaway scam sites.")

    # Brand impersonation: brand name in the address but not the brand's real site.
    label_text = host.replace(".", " ").replace("-", " ")
    path_text = unquote(f"{parts.path} {parts.query}" if parts else "").lower()
    sld = rep.registrable.split(".")[0]
    sk_sld = _skeleton(sld)
    for key, brand in ({} if rep.registrable in BENIGN_LOOKALIKES else BRANDS).items():
        tokens = re.findall(r"[a-z0-9]+", label_text)
        exact_short = key in SHORT_BRANDS_NEED_EXACT
        if exact_short:
            in_host = key in tokens
        else:
            in_host = any(t == key or t.startswith(key) or (len(key) >= 6 and key in t) for t in tokens)
        if in_host and rep.registrable in BENIGN_LOOKALIKES:
            in_host = False
        if in_host:
            rep.impersonates = brand["name"]
            rep.add(
                "brand_in_wrong_domain",
                "high",
                f"The address mentions {brand['name']} but isn't {brand['name']}'s real website ({', '.join(brand['domains'][:2])}).",
            )
            break
        # Typosquats: close spelling of the brand's own domain name
        for d in brand["domains"]:
            real = d.split(".")[0]
            if len(real) < 5 or len(sld) < 4:
                continue
            dist = _levenshtein(_skeleton(real), sk_sld)
            if sk_sld != _skeleton(real) and dist <= 2 and abs(len(real) - len(sld)) <= 2:
                rep.impersonates = brand["name"]
                rep.add("lookalike_domain", "high", f"'{rep.registrable}' is spelled almost like {brand['name']}'s real site {d}.")
                break
            if sk_sld == _skeleton(real) and sld != real:
                rep.impersonates = brand["name"]
                rep.add("lookalike_domain", "high", f"'{rep.registrable}' swaps letters for look-alikes to imitate {d}.")
                break
        if rep.impersonates:
            break
        if not exact_short and len(key) >= 5 and key in path_text:
            rep.add("brand_in_path", "medium", f"The link's path mentions {brand['name']} but the site isn't {brand['name']}'s.")
            rep.impersonates = rep.impersonates or brand["name"]
            break

    if parts and parts.scheme == "http":
        rep.add("no_https", "low", "The link isn't secure (http, not https).")

    if parts and re.search(r"(?i)\.(apk|exe|scr|msi|dmg|pkg|bat|js|vbs|iso)(?:$|\?)", parts.path or ""):
        rep.add("downloads_app", "high", "The link downloads a program or app, which can take over your device.")

    return rep


OFFICIAL_DOMAINS = all_official_domains()
