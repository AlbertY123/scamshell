#!/usr/bin/env python3
"""ScamShell checker command line.

Examples:
  python3 check.py --text "Your parcel is held. Pay $2.99 at auspost-redelivery.top"
  python3 check.py --input /sandbox/message.txt --country AU
  python3 check.py --eml suspicious.eml --online --pretty

Prints one JSON report on stdout. Exit code 0 always means the check ran; read
"rule_hint" (rules only) and "verdict_floor" (red only on hard evidence). Exit code 2 means bad arguments or unreadable input.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scamcheck.core import check_email, check_text, qr_report
from scamcheck.bridge import check_image  # noqa: E402


def _looks_like_email(raw: str) -> bool:
    head = raw[:2000].lower()
    return ("\nfrom:" in "\n" + head or head.startswith("from:")) and ("\nsubject:" in head or "\nreceived:" in head or "\nmime-version:" in head)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check a message for scam warning signs.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--qr", help="Staged image file, decoded only via the OpenShell relay")
    src.add_argument("--text", help="Message text to check")
    src.add_argument("--input", help="Path to a text file (or '-' for stdin)")
    src.add_argument("--eml", help="Path to a raw email (.eml)")
    ap.add_argument("--country", default=os.environ.get("SCAMSHELL_COUNTRY", "AU"),
                    help="Country for reporting advice: AU, US, UK, CA, NZ (default AU)")
    ap.add_argument("--online", action="store_true",
                    help="Also run live reputation lookups (domain age, Safe Browsing, URLhaus)")
    ap.add_argument("--pretty", action="store_true", help="Indent the JSON")
    args = ap.parse_args(argv)

    try:
        if args.qr:
            response = check_image(args.qr)
            report = qr_report(response) if "items" in response else response
        elif args.text is not None:
            report = check_text(args.text, args.country, args.online)
        elif args.eml:
            with open(args.eml, "rb") as fh:
                report = check_email(fh.read(), args.country, args.online)
        else:
            if args.input == "-":
                raw = sys.stdin.read()
            else:
                with open(args.input, encoding="utf-8", errors="replace") as fh:
                    raw = fh.read()
            report = check_email(raw, args.country, args.online) if _looks_like_email(raw) else check_text(raw, args.country, args.online)
    except OSError as e:
        print(json.dumps({"error": f"could not read input: {e.strerror or e}"}), file=sys.stderr)
        return 2

    json.dump(report, sys.stdout, ensure_ascii=False, indent=2 if args.pretty else None)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
