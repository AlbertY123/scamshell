"""A private Unix socket in each agent. No OpenShell CLI or host access in agents."""
from __future__ import annotations

import base64
import json
import os
import socket
import sys
import time
from pathlib import Path

SOCKET = "/tmp/scamshell-quarantine.sock"
LIMIT = 9_000_000
UNAVAILABLE = {"status": "unavailable", "items": [], "results": {}}


def relay():
    """Host starts this relay with OpenShell exec. Each message is one JSON line."""
    os.umask(0o077)
    with socket.socket(socket.AF_UNIX) as server:
        Path(SOCKET).unlink(missing_ok=True)
        server.bind(SOCKET)
        server.listen(4)
        server.settimeout(8)
        while True:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                # Detect a disconnected host even when the sandbox is idle.
                print("ping", flush=True)
                if sys.stdin.buffer.readline(16) != b"pong\n":
                    return
                continue
            with conn:
                try:
                    conn.settimeout(5)
                    data = conn.makefile("rb").readline(LIMIT + 1)
                    if len(data) > LIMIT or not data.endswith(b"\n"):
                        continue
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
                    reply = sys.stdin.buffer.readline(262145)
                    if not reply.endswith(b"\n"):
                        return
                    conn.sendall(reply)
                except (TimeoutError, ConnectionError):
                    continue


def request(payload: dict) -> dict:
    if not os.path.isdir("/sandbox") and not os.path.exists(SOCKET):
        return UNAVAILABLE
    try:
        data = json.dumps(payload, ensure_ascii=False).encode() + b"\n"
        if len(data) > LIMIT:
            return UNAVAILABLE
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(54)
            for i in range(13):
                try:
                    conn.connect(SOCKET)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if i == 12:
                        return UNAVAILABLE
                    time.sleep(.25)
            conn.sendall(data)
            result = json.loads(conn.makefile("rb").readline(262145))
            if isinstance(result, dict) and result.get("status") in ("ok", "offline"):
                return result
    except (ValueError, OSError, RecursionError):
        pass
    return UNAVAILABLE


def reputation(items, results):
    domains = {x["domain"] for x in items if x.get("domain")}
    selected = {d: r for d, r in results.items() if d in domains}
    flagged = [d for d, r in selected.items() if r["flagged"]]
    statuses = {r["safe_browsing"] for r in selected.values()}
    return {"scope": "registrable domain only", "domains": list(selected),
            "withheld": sum(1 for x in items if not x.get("domain")),
            "domain_age": {d: {"status": r["rdap"], "age_days": r["age_days"]} for d, r in selected.items()},
            "urlhaus": {d: {"status": r["urlhaus"], "flagged": r["listed"]} for d, r in selected.items()},
            "safe_browsing": {"status": next(iter(statuses)) if len(statuses) == 1 else "skipped",
                              "flagged": flagged}}


def check_image(path):
    try:
        with open(path, "rb") as f:
            data = f.read(6 * 1024 * 1024 + 1)
        if len(data) > 6 * 1024 * 1024:
            raise ValueError
    except (ValueError, OSError):
        return {"status": "unreadable", "error": "Send a clear PNG, JPEG or WebP under 6 MiB."}
    return request({"qr": base64.b64encode(data).decode("ascii")})


if __name__ == "__main__":
    relay()
