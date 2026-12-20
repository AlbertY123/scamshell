"""Fixed, isolated OpenShell entry points. Only 'reputation' has network access."""
from __future__ import annotations

import base64
import io
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scamcheck.domains import analyse_url
from scamcheck.privacy import MAX_LINKS, export_domain

MAX_IMAGE = 6 * 1024 * 1024


def decode_image(data):
    from PIL import Image, ImageOps
    import zxingcpp

    if len(data) > MAX_IMAGE:
        raise ValueError("Size limit")
    with Image.open(io.BytesIO(data), formats=("PNG", "JPEG", "WEBP")) as image:
        if image.width * image.height > 16_000_000 or getattr(image, "n_frames", 1) != 1:
            raise ValueError("Image dimensions")
        grey = ImageOps.exif_transpose(image).convert("RGB").convert("L")
        codes = zxingcpp.read_barcodes(grey, formats=zxingcpp.BarcodeFormat.QRCode)
    if len(codes) > 8:
        raise ValueError("Too many codes")
    return [code.bytes.decode("utf-8", errors="replace").strip() for code in codes]


def inspect_link(value):
    # No free text from the payload, parser, findings or service crosses this boundary.
    if not isinstance(value, str) or len(value) > 8192:
        return {"kind": "unsupported"}
    if value.lower().startswith("www."):
        value = "https://" + value
    if not value.lower().startswith(("https://", "http://")):
        return {"kind": "non_web"}
    domain = export_domain(value)
    if not domain:
        return {"kind": "withheld"}
    parts = urlsplit(value)
    removed = [k for k, v in (("credentials", parts.username is not None),
               ("subdomain", parts.hostname.lower().rstrip(".") != domain),
               ("port", parts.port), ("path", parts.path not in ("", "/")),
               ("query", parts.query), ("fragment", parts.fragment)) if v]
    report = analyse_url(value)
    return {"kind": "web", "domain": domain, "removed": removed,
            "findings": [{"id": f["id"], "severity": f["severity"]} for f in report.findings],
            "brand": report.impersonates, "official": report.is_official}


def inspect_request(request):
    if set(request) == {"qr"}:
        urls = decode_image(base64.b64decode(request["qr"], validate=True))
    elif set(request) == {"urls"}:
        urls = request["urls"]
    else:
        raise ValueError("Unknown request")
    if not isinstance(urls, list) or len(urls) > MAX_LINKS:
        raise ValueError("Invalid link list")
    return [inspect_link(u) for u in urls]


if __name__ == "__main__":
    try:
        request = json.loads(sys.stdin.buffer.readline(9_000_001))
        if sys.argv[1] == "reputation":
            from scamcheck.intel import lookup_all
            output = lookup_all(request)
        else:
            output = inspect_request(request)
        print(json.dumps(output))
    except Exception:
        # In particular do not let decoding errors print parts of a QR.
        print('{"error":"Could not process this input"}')
        sys.exit(2)
