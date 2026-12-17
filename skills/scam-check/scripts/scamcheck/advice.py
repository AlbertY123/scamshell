"""Country-specific 'what to do' and 'report it' advice.

Kept to official government or well-known non-profit services. Check these before
each release; services do change.
"""
from __future__ import annotations

ADVICE: dict[str, dict] = {
    "AU": {
        "report": "Report it at scamwatch.gov.au. If you lost money or shared details, contact your bank straight away, then IDCARE (idcare.org) for free support.",
        # Checked against scamwatch.gov.au on 2026-12-17: the official form, and the page with
        # scam information in 21 other languages (Chinese, Vietnamese, Arabic, Korean, Hindi and more).
        "report_link": "https://www.scamwatch.gov.au/report-a-scam",
        "report_name": "Scamwatch",
        "in_your_language": "https://www.scamwatch.gov.au/stop-check-protect/in-your-language",
        "bank": "Call your bank on the number on the back of your card or in its official app.",
    },
    "US": {
        "report": "Report it at ReportFraud.ftc.gov. Forward scam texts to 7726 (SPAM).",
        "bank": "Call your bank on the number on the back of your card or in its official app.",
    },
    "UK": {
        "report": "Report scam emails to report@phishing.gov.uk and scam texts to 7726. If you lost money, report it to Action Fraud (actionfraud.police.uk) or call 159 to reach your bank.",
        "bank": "Call 159 to be connected safely to your bank, or use the number on the back of your card.",
    },
    "CA": {
        "report": "Report it to the Canadian Anti-Fraud Centre (antifraudcentre-centreantifraude.ca) or call 1-888-495-8501. Forward scam texts to 7726.",
        "bank": "Call your bank on the number on the back of your card or in its official app.",
    },
    "NZ": {
        "report": "Forward scam texts free to 7726 and report scams to Netsafe (netsafe.org.nz) or the National Cyber Security Centre (ncsc.govt.nz).",
        "bank": "Call your bank on the number on the back of your card or in its official app.",
    },
}

DEFAULT_COUNTRY = "AU"

NEXT_STEP = {
    "red": "Don't tap any links, don't reply, and don't call numbers in the message.",
    "amber": "Don't use the links or numbers in the message. Check it yourself through the official app or website, or call a number you already know.",
    "green": "No red flags found. If anything still feels off, check through the official app or website rather than the message.",
}

CLICKED = {
    "red": "If you already tapped the link or entered details: change that password, and if it involved money or card details, call your bank now.",
}


def for_country(code: str | None) -> dict:
    code = (code or DEFAULT_COUNTRY).upper()
    if code == "GB":
        code = "UK"
    return {"country": code if code in ADVICE else DEFAULT_COUNTRY, **ADVICE.get(code, ADVICE[DEFAULT_COUNTRY])}
