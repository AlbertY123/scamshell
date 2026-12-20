"""Domain export boundary. No DNS, HTTP, or online suffix-list updates."""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
MAX_DOMAINS = 5
MAX_LINKS = 100


@lru_cache(maxsize=1)
def suffixes():
    # The bundled Mozilla Public Suffix List includes exceptions, wildcards and
    # private hosting platforms. A tenant on a private suffix is not exported.
    rules = {}
    private = False
    with Path(__file__).with_name("public_suffix_list.dat").open(encoding="utf-8") as f:
        for line in f:
            if line.startswith("// ===BEGIN PRIVATE"):
                private = True
            rule = line.split("//", 1)[0].strip()
            if rule:
                rules[rule.encode("idna").decode("ascii")] = private
    if not private or len(rules) < 5000:
        raise ValueError("Incomplete offline suffix list")
    return rules


def registrable(host: str, *, public_only=False) -> str:
    try:
        if not host or len(host) > 254 or "%" in host or ":" in host:
            return ""
        host = host.removesuffix(".").lower()
        if not host.isascii():
            encoded = host.encode("idna").decode("ascii")
            if encoded.encode().decode("idna") != host:
                return ""  # avoid lossy IDNA mappings
            host = encoded
        labels = host.split(".")
        if len(host) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(x) for x in labels):
            return ""
        for label in labels:
            if label.startswith("xn--"):
                label.encode().decode("idna")
        try:
            ipaddress.ip_address(host)
            return ""
        except ValueError:
            pass
        rules = suffixes()
        for i in range(len(labels)):
            tail = ".".join(labels[i:])
            wild = "*." + ".".join(labels[i + 1:])
            if "!" + tail in rules:
                return "" if public_only and rules["!" + tail] else tail
            rule = tail if tail in rules else wild
            if rule in rules:
                if i == 0 or (public_only and rules[rule]):
                    return ""
                return ".".join(labels[i - 1:])
    except (UnicodeError, ValueError, OSError):
        return ""
    return ""  # unknown / local suffix


def export_domain(url: str) -> str:
    if not isinstance(url, str) or len(url) > 8192 or "\\" in url or re.search(r"[\s\x00-\x1f\x7f]", url):
        return ""
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return ""
        if parts.port == 0 or parts.netloc.endswith(":") or parts.netloc.count("@") > 1:
            return ""
        domain = registrable(parts.hostname, public_only=True)
        # Skip obvious personal identifiers even in the registrable label.
        label = domain.partition(".")[0]
        if re.search(r"\d{7,}|[0-9a-f]{20,}", label) or len(label) > 48:
            return ""
        return domain
    except (UnicodeError, ValueError):
        return ""


def validated(domains):
    if not isinstance(domains, list) or not (0 < len(domains) <= MAX_DOMAINS):
        raise ValueError("Invalid domain count")
    for domain in domains:
        if not isinstance(domain, str) or not domain or export_domain("https://" + domain) != domain:
            raise ValueError("Expected a registrable domain only")
    return list(dict.fromkeys(domains))
