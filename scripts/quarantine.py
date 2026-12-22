#!/usr/bin/env python3
"""Host coordinator. Fixed OpenShell commands only. No agent-supplied commands or paths."""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[1]
HOME = Path(os.environ.get("SCAMSHELL_HOME", Path.home() / ".scamshell"))
GUEST = "/usr/local/lib/scamshell/skills/scam-check/scripts"
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "skills/scam-check/scripts"))
import image_tag
import sandbox_name
from scamcheck import bridge, privacy
from scamcheck.extract import extract
from scamcheck.score import combine

IMAGE = image_tag.tag(str(ROOT))
PROFILES = {"HAS_GOOGLE_SAFE_BROWSING_API_KEY": "scamshell-safe-browsing",
            "HAS_URLHAUS_AUTH_KEY": "scamshell-urlhaus"}
ERRORS = (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError,
          RuntimeError, RecursionError, AttributeError)
PROBE = """import errno, socket
try:
    socket.create_connection(('192.0.2.1', 443), timeout=2)
except OSError as e:
    if e.errno in (errno.EACCES, errno.EPERM):
        print('denied')
"""


def providers():
    settings = HOME / "settings.env"
    lines = settings.read_text().splitlines() if settings.exists() else []
    return [name for key, name in PROFILES.items() if key + "=1" in lines]


def shell(*args, data=None, timeout=10):
    return subprocess.run(["openshell", "sandbox", *args], input=data or b"",
                          capture_output=True, timeout=timeout, check=True).stdout


def describe(name):
    return json.loads(shell("get", name, "-o", "json"))


def verify(name, offline, expected):
    info = describe(name)
    policy = info["policy"]
    attached = json.loads(shell("provider", "list", name, "-o", "json")).get("providers", [])
    if info["phase"] != "Ready" or sorted(p["name"] for p in attached) != sorted(expected):
        raise RuntimeError("Unexpected sandbox state or providers")
    if (policy["process"]["run_as_user"] != "sandbox"
            or policy["landlock"]["compatibility"] != "hard_requirement"
            or set(policy["filesystem_policy"]["read_write"]) - {"/sandbox", "/tmp", "/dev/null"}):
        raise RuntimeError("Unexpected process or filesystem policy")
    rules = policy.get("network_policies", {})
    if offline and rules:
        raise RuntimeError("Quarantine has network access")
    if not offline:
        allowed = {"rdap.org", "rdap.verisign.com"}
        if "scamshell-safe-browsing" in expected:
            allowed.add("safebrowsing.googleapis.com")
        if "scamshell-urlhaus" in expected:
            allowed.add("urlhaus-api.abuse.ch")
        hosts = {e["host"] for rule in rules.values() for e in rule["endpoints"]}
        if hosts != allowed:
            raise RuntimeError("Unexpected reputation policy")


def removed(name):
    for _ in range(24):
        try:
            describe(name)
        except subprocess.CalledProcessError as exc:
            if b"not found" in exc.stderr.lower():
                return True
            raise
        time.sleep(.2)
    return False


@contextmanager
def worker(offline, log, check_id):
    name = ("quarantine-" if offline else "reputation-") + check_id
    policy = ROOT / "openshell" / ("quarantine.yaml" if offline else "policy.yaml")
    expected = [] if offline else providers()
    args = [v for provider in expected for v in ("--provider", provider)]
    shell("create", "--from", IMAGE, "--name", name, "--policy", str(policy),
          "--no-auto-providers", "--no-keep", "--detach", "--no-tty",
          "--cpu", "1", "--memory", "512Mi", "--timeout", "18", *args,
          "--", "sleep", "75", timeout=23)
    try:
        verify(name, offline, expected)
        mode = "offline quarantine" if offline else "domain reputation"
        log(f"OpenShell  {name}  ·  {mode}  ·  {len(expected)} provider(s)")
        yield name
    finally:
        # --no-keep + the finite main process is also a backstop on host interruption.
        try:
            shell("delete", name)
        except subprocess.CalledProcessError as exc:
            if b"not found" not in exc.stderr.lower():
                raise
        if not removed(name):
            raise RuntimeError("Sandbox cleanup not confirmed")
        log(f"Removed    {name}")


def invoke(name, mode, data):
    return json.loads(shell("exec", "--no-tty", "--no-login-shell", name, "--", "python3", "-I",
                            GUEST + "/quarantine_worker.py", mode, data=data, timeout=18))


def process(data, log=lambda _: None, prove=False):
    if not data or len(data) > bridge.LIMIT or data.count(b"\n") != 1:
        raise ValueError("Invalid request")
    check_id = secrets.token_hex(4)
    with worker(True, log, check_id) as name:
        if prove:
            evidence = shell("exec", "--no-tty", name, "--", "python3", "-I", "-c", PROBE)
            if evidence.strip() != b"denied":
                raise RuntimeError("No permission denial observed")
            log("Blocked    outbound TCP to test address 192.0.2.1:443 (permission denied)")
        items = invoke(name, "inspect", data)
        if not isinstance(items, list) or len(items) > privacy.MAX_LINKS:
            raise ValueError("Invalid quarantine output")
        domains = []
        for item in items:
            if item["kind"] == "web":
                d = privacy.validated([item["domain"]])[0]
                if d not in domains and len(domains) < privacy.MAX_DOMAINS:
                    domains.append(d)
                log("Retained   " + d + "  ·  removed " + (", ".join(item["removed"]) or "nothing"))
            else:
                log("Withheld   non-web or unsupported destination")
    response = {"status": "ok", "items": items, "results": {}}
    if domains:
        try:
            with worker(False, log, check_id) as name:
                outbound = json.dumps(privacy.validated(domains)).encode() + b"\n"
                log("Lookup     " + outbound.decode().strip())
                results = invoke(name, "reputation", outbound)
                if set(results) != set(domains):
                    raise ValueError("Unexpected results")
                response["results"] = results
        except ERRORS as exc:
            response["status"] = "offline"
            log("Reputation unavailable (" + type(exc).__name__ + ")")
    return response


def supervisor_lost(info):
    return info.get("phase") == "Error" and any(
        c.get("type") == "Ready" and c.get("reason") == "ControlSupervisorExited"
        for c in info.get("conditions", [])
    )


def serve(agent, workspace):
    runtime = sandbox_name.computed_name(sandbox_name.scope_key(agent, str(HOME / workspace)))
    retry_after = 0
    while True:
        try:
            name = sandbox_name.resolve(runtime, str(HOME))
            info = describe(name)
            # Docker Desktop restarts can strand an existing agent in Error.
            # Preserve its workspace and never start an intentionally stopped agent.
            if supervisor_lost(info) and time.monotonic() >= retry_after:
                retry_after = time.monotonic() + 300
                shell("stop", name, timeout=40)
                shell("start", name, timeout=60)
                info = describe(name)
            if info["phase"] != "Ready":
                time.sleep(5)
                continue
            with subprocess.Popen(["openshell", "sandbox", "exec", "--no-tty", "--no-login-shell",
                                   name, "--", "python3", "-I", "-u", GUEST + "/scamcheck/bridge.py"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL) as pipe:
                try:
                    while True:
                        data = pipe.stdout.readline(bridge.LIMIT + 1)
                        if not data or len(data) > bridge.LIMIT:
                            break
                        if data == b"ping\n":
                            reply = b"pong\n"
                        else:
                            try:
                                result = process(data)
                            except ERRORS as exc:
                                print(agent, "quarantine unavailable", type(exc).__name__, file=sys.stderr)
                                result = bridge.UNAVAILABLE
                            reply = json.dumps(result).encode() + b"\n"
                        pipe.stdin.write(reply)
                        pipe.stdin.flush()
                finally:
                    pipe.terminate()
        except ERRORS:
            pass
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--serve", action="store_true")
    src.add_argument("--qr", type=Path)
    src.add_argument("--demo", action="store_true")
    src.add_argument("--stdin", action="store_true", help="read text from stdin")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--media", action="store_true", help="OpenClaw image description")
    args = parser.parse_args()
    if args.serve:
        threading.Thread(target=serve, args=("inbox_guard", "workspace-inbox"), daemon=True).start()
        serve("scamshell", "workspace")
    def log(text):
        if not args.json and not args.media:
            print(text, flush=True)
    start = time.monotonic()
    try:
        if args.stdin:
            urls = extract(sys.stdin.read(200000)).urls[:25]
            if not urls:
                log("No web link found.")
                return 2
            data = {"urls": urls}
        else:
            path = ROOT / "demo/quarantine/parcel.png" if args.demo else args.qr
            with path.open("rb") as f:
                raw = f.read(6 * 1024 * 1024 + 1)
            if len(raw) > 6 * 1024 * 1024:
                raise ValueError("Image too large")
            data = {"qr": base64.b64encode(raw).decode()}
        log("ScamShell  /  NVIDIA OpenShell  ·  " + ("URL" if args.stdin else "QR") + " quarantine")
        if args.demo:
            log("Synthetic  parcel QR with a recipient ID, email and payment token")
        response = process(json.dumps(data).encode() + b"\n", log, args.demo)
    except ERRORS as exc:
        log(f"Quarantine failed ({type(exc).__name__}). Check OpenShell, image and input. No raw lookup fallback.")
        response = bridge.UNAVAILABLE
    if args.media:
        if response["status"] == "ok" and not response["items"]:
            # No QR symbol detected. Let native vision handle ordinary screenshots.
            return 1
        from scamcheck.core import qr_report
        print("ScamShell QR evidence " + json.dumps(qr_report(response), ensure_ascii=False))
        return 0
    if args.json:
        print(json.dumps(response))
    elif response["status"] != "unavailable":
        if not response["items"]:
            log("No QR found. Try a clearer crop with a white border. No lookup made.")
        for d, res in response["results"].items():
            age = res["age_days"]
            log(f"{d}  ·  RDAP {res['rdap']}" + (f" ({age} days)" if age is not None else "")
                + "  ·  URLhaus " + ("listed" if res["listed"] else res["urlhaus"])
                + "  ·  Safe Browsing " + ("listed" if res["flagged"] else res["safe_browsing"]))
        for item in response["items"]:
            if item["kind"] == "web":
                hint = combine([], [item], bridge.reputation([item], response["results"]))
                if item["brand"]:
                    log("Warning    " + item["brand"] + " appears in a link outside its official domain.")
                log("Evidence   " + (", ".join(f["id"].replace("_", " ") for f in item["findings"]) or "no local flags")
                    + "  ·  " + ("likely scam" if hint["rule_hint"] == "red" else "verify independently"))
        if any(x.get("brand") for x in response["items"]):
            log("Next step  Do not pay through this link. Check in the official app.")
        log(f"Finished in {time.monotonic()-start:.1f}s. No destination opened. Domain checks cannot clear a specific page.")
    if args.demo and not any(r.get("rdap") == "ok" or r.get("urlhaus") == "ok" or
                             r.get("safe_browsing") == "ok" for r in response["results"].values()):
        return 1
    return 0 if response["status"] == "ok" and response["items"] else 1


if __name__ == "__main__":
    sys.exit(main())
