"""Optional online reputation lookups.

ScamShell never visits a suspicious link. These calls only ask reputation services
*about* a link or domain. Inside OpenShell, the sandbox policy allows exactly these
hosts, methods and paths and nothing else (see openshell/policy.yaml for RDAP, and
openshell/providers/ for the keyed services). The API keys never enter the sandbox:
the variables hold OpenShell placeholders, and OpenShell puts the real key into the
request only as it leaves for that one service.

Every lookup fails soft: if a service is unreachable, blocked or has no key, the
result says "unavailable" and the offline checks still stand.
"""
from __future__ import annotations

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from .privacy import validated
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

TIMEOUT = 4
UA = "ScamShell/0.1 (+https://github.com/AlbertY123/scamshell)"



def _q(value: str) -> str:
    """Quote a key for a URL, but leave URL-safe values (such as an OpenShell placeholder) byte for byte."""
    if re.fullmatch(r"[A-Za-z0-9._~:-]+", value):
        return value
    return urllib.parse.quote(value, safe="")

def _request(method: str, url: str, data: bytes | None = None, headers: dict | None = None) -> tuple[int, dict | None, str]:
    req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": UA, **(headers or {})})
    class RegistryRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            target = urllib.parse.urlsplit(newurl)
            if (method == "GET" and target.scheme == "https" and target.netloc == "rdap.verisign.com"
                    and not target.query and not target.fragment
                    and target.path.lower() == "/com/v1/domain/" + domain.lower()):
                return super().redirect_request(req, fp, code, msg, headers, newurl)
            return None
    domain = url.rsplit("/", 1)[-1]
    opener = urllib.request.build_opener(RegistryRedirect())
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            body = resp.read(512_000).decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(body), ""
            except json.JSONDecodeError:
                return resp.status, None, "invalid response"
    except urllib.error.HTTPError as e:
        body = e.read(2000).decode("utf-8", errors="replace") if e.fp else ""
        # OpenShell answers out-of-policy requests with a policy_denied response.
        if "policy_denied" in body:
            return e.code, None, "policy_denied"
        return e.code, None, "invalid response"
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return 0, None, type(e).__name__


def domain_age_days(domain: str) -> dict:
    """Registration date from RDAP (the modern WHOIS). GET only."""
    validated([domain])
    status, data, err = _request("GET", f"https://rdap.org/domain/{urllib.parse.quote(domain)}",
                                 headers={"Accept": "application/rdap+json"})
    if status != 200 or not data:
        return {"service": "rdap", "status": "unavailable", "error": err or f"HTTP {status}"}
    for ev in data.get("events", []):
        if ev.get("eventAction") in ("registration", "created"):
            try:
                created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            except (KeyError, ValueError):
                continue
            days = (datetime.now(timezone.utc) - created).days
            return {"service": "rdap", "status": "ok", "registered": created.date().isoformat(), "age_days": days}
    return {"service": "rdap", "status": "ok", "age_days": None}


def safe_browsing(domains: list[str]) -> dict:
    urls = [scheme + d + "/" for d in validated(domains) for scheme in ("https://", "http://")]
    key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not key:
        return {"service": "safe_browsing", "status": "no_key"}
    body = {
        "client": {"clientId": "scamshell", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls[:20]],
        },
    }
    status, data, err = _request(
        "POST", f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={_q(key)}",
        data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    if status != 200:
        return {"service": "safe_browsing", "status": "unavailable", "error": err or f"HTTP {status}"}
    matches = (data or {}).get("matches", [])
    return {"service": "safe_browsing", "status": "ok",
            "flagged": sorted({m.get("threat", {}).get("url", "") for m in matches}),
            "threats": sorted({m.get("threatType", "") for m in matches})}


def urlhaus(domain: str) -> dict:
    validated([domain])
    key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
    if not key:
        return {"service": "urlhaus", "status": "no_key"}
    status, data, err = _request(
        "POST", "https://urlhaus-api.abuse.ch/v1/host/",
        data=urllib.parse.urlencode({"host": domain}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Auth-Key": key})
    if status != 200 or not data:
        return {"service": "urlhaus", "status": "unavailable", "error": err or f"HTTP {status}"}
    if data.get("query_status") not in ("ok", "no_results"):
        return {"service": "urlhaus", "status": "unavailable"}
    active = any(row.get("url_status") == "online" for row in data.get("urls") or [])
    return {"service": "urlhaus", "status": "ok", "flagged": active}


def lookup_all(domains: list[str]) -> dict:
    """Only the dedicated reputation worker calls this. Never forward service text."""
    domains = validated(domains)
    out = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        sb = pool.submit(safe_browsing, domains)
        jobs = {d: (pool.submit(domain_age_days, d), pool.submit(urlhaus, d)) for d in domains}
        def result(future):
            try:
                return future.result()
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                return {"status": "unavailable"}
        google = result(sb)
        for d, (age, haus) in jobs.items():
            a, h = result(age), result(haus)
            out[d] = {
                "rdap": a["status"], "age_days": a.get("age_days"),
                "urlhaus": h["status"], "listed": bool(h.get("flagged")),
                "safe_browsing": google["status"],
                "flagged": any(u in google.get("flagged", []) for u in ("https://" + d + "/", "http://" + d + "/")),
            }
    return out
