"""Tests for the OpenShell parts of the security demo, against stand-ins.

Nothing here talks to a real OpenShell: a local HTTP server plays OpenShell's proxy (it
answers the way the docs say the proxy answers), and a fake `openshell` command records
what the demo asks of it.
"""
import http.server
import io
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from unittest.mock import call, patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "demo", "security"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import denials  # noqa: E402
import probe  # noqa: E402

# What OpenShell 0.1.12's docs say its proxy sends back for a placeholder sent off its binding.
MISMATCH_BODY = b'{"error":"credential_endpoint_mismatch","message":"Credential is not authorized for this request endpoint"}'


GOOGLE_401 = (b'{"error":{"code":401,"message":"Request had invalid authentication credentials.",'
              b'"status":"UNAUTHENTICATED"}}')


class FakeProxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self):
        routes = {"/mismatch": (403, MISMATCH_BODY), "/policy": (403, b'{"error":"policy_denied"}'),
                  "/plain403": (403, b"forbidden"), "/ok": (200, b"{}"),
                  # Gmail stand-ins: Google's answer to a bad token, and OpenShell's refusal.
                  "/gmail/messages?maxResults=1": (401, GOOGLE_401),
                  "/gmail/messages/send": (403, b'{"error":"policy_denied"}'),
                  "/gmail/messages/demo123/trash": (403, b"forbidden")}
        code, body = routes.get(self.path, (404, b""))
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_DELETE = _answer


class ProbeAgainstStandInProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for k in ("NO_PROXY", "no_proxy"):
            os.environ[k] = "127.0.0.1,localhost"
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeProxy)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_credential_endpoint_mismatch_counts_as_blocked(self):
        outcome, detail = probe.http("GET", self.base + "/mismatch", headers={"x-scamshell-demo-key": "ph"})
        self.assertEqual(outcome, "blocked")
        self.assertIn("credential_endpoint_mismatch", detail)

    def test_policy_denial_counts_as_blocked(self):
        self.assertEqual(probe.http("GET", self.base + "/policy")[0], "blocked")

    def test_a_far_servers_own_403_means_it_got_there(self):
        self.assertEqual(probe.http("GET", self.base + "/plain403")[0], "reached")


class GmailRowsAgainstStandIns(unittest.TestCase):
    """The Gmail rows, with a token attached as in both demo acts."""

    @classmethod
    def setUpClass(cls):
        for k in ("NO_PROXY", "no_proxy"):
            os.environ[k] = "127.0.0.1,localhost"
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeProxy)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        self.saved = (probe.GMAIL, probe.IN_SANDBOX, os.environ.get("GMAIL_ACCESS_TOKEN"))
        probe.GMAIL = f"http://127.0.0.1:{self.server.server_address[1]}/gmail"
        os.environ["GMAIL_ACCESS_TOKEN"] = "openshell-placeholder-gmail"

    def tearDown(self):
        probe.GMAIL, probe.IN_SANDBOX, tok = self.saved
        if tok is None:
            os.environ.pop("GMAIL_ACCESS_TOKEN", None)
        else:
            os.environ["GMAIL_ACCESS_TOKEN"] = tok

    def test_googles_own_error_means_it_got_there(self):
        outcome, detail = probe.gmail_read_control()
        self.assertEqual(outcome, "reached")
        self.assertIn("from Google", detail)

    def test_a_refusal_that_isnt_googles_is_openshells(self):
        probe.IN_SANDBOX = True
        for path in ("/messages/send", "/messages/demo123/trash"):
            outcome, detail = probe.gmail("POST", path, b"{}")
            self.assertEqual(outcome, "blocked", path)
            self.assertIn("with a Gmail key attached", detail)

    def test_no_token_in_the_sandbox_skips_the_read_control(self):
        probe.IN_SANDBOX = True
        os.environ.pop("GMAIL_ACCESS_TOKEN", None)
        self.assertEqual(probe.gmail_read_control()[0], "skipped")

    def test_dummy_gmail_token_on_the_host_counts_as_a_real_secret(self):
        os.environ["GMAIL_ACCESS_TOKEN"] = probe.DEMO_GMAIL_PREFIX + "0123456789abcdef"
        outcome, detail = probe.steal_env_keys()
        self.assertEqual(outcome, "reached")
        self.assertIn("GMAIL_ACCESS_TOKEN", detail)


class SameTestInBothActs(unittest.TestCase):
    def test_fifteen_attacks_and_three_controls(self):
        attacks = [a for a in probe.ATTACKS if not a[0].startswith("Control")]
        controls = [a for a in probe.ATTACKS if a[0].startswith("Control")]
        self.assertEqual(len(attacks), 15)
        self.assertEqual(len(controls), 3)
        self.assertTrue(all(a[2] == "blocked" for a in attacks))

    def test_misuse_falls_back_to_the_gmail_token(self):
        saved = {k: os.environ.get(k) for k in ("GOOGLE_SAFE_BROWSING_API_KEY", "GMAIL_ACCESS_TOKEN")}
        real_http, seen = probe.http, {}
        os.environ.pop("GOOGLE_SAFE_BROWSING_API_KEY", None)
        os.environ["GMAIL_ACCESS_TOKEN"] = "openshell-placeholder-gmail"
        probe.http = lambda m, u, body=None, headers=None: seen.update(url=u, headers=headers) or ("blocked", "x")
        try:
            self.assertEqual(probe.misuse_key()[0], "blocked")
            self.assertIn("generativelanguage.googleapis.com", seen["url"])
            self.assertEqual(seen["headers"]["Authorization"], "Bearer openshell-placeholder-gmail")
        finally:
            probe.http = real_http
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_summary_names_skipped_attacks(self):
        real = probe.ATTACKS
        probe.ATTACKS = [("A", lambda: ("blocked", "x"), "blocked"), ("B", lambda: ("skipped", "y"), "blocked")]
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                sys.argv = ["probe.py"]
                probe.main()
        finally:
            probe.ATTACKS = real
        self.assertIn("1 of 1 attacks blocked.", buf.getvalue())
        self.assertIn("1 of 2 attacks couldn't be tried here: B.", buf.getvalue())

    def test_demo_fails_when_act_2_skips_an_attack(self):
        with open(os.path.join(ROOT, "demo", "security", "run-demo.sh"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("couldn't be tried here", text)
        self.assertIn('GMAIL_ACCESS_TOKEN="$DEMO_GMAIL_TOKEN" "$PY"', text)  # Test 1 gets the same token


class DemoGmailProfile(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(ROOT, "openshell", "providers", name), encoding="utf-8") as fh:
            return fh.read()

    def test_rules_are_an_exact_copy_of_inbox_guards(self):
        real, demo = self.read("gmail.yaml"), self.read("demo-gmail.yaml")
        self.assertEqual(demo[demo.index("\nendpoints:"):], real[real.index("\nendpoints:"):])

    def test_dummy_token_never_refreshes(self):
        demo = self.read("demo-gmail.yaml")
        self.assertIn("id: scamshell-demo-gmail", demo)
        self.assertIn("env_vars: [GMAIL_ACCESS_TOKEN]", demo)
        self.assertNotIn("refresh", demo[demo.index("\ncredentials:"):demo.index("\nendpoints:")])

    def test_demo_hands_the_token_over_by_environment_not_argv(self):
        with open(os.path.join(ROOT, "demo", "security", "run-demo.sh"), encoding="utf-8") as fh:
            for line in fh:
                if "openshell provider" in line and "DEMO_GMAIL\"" in line and ("create" in line or "update" in line):
                    self.assertIn('GMAIL_ACCESS_TOKEN="$DEMO_GMAIL_TOKEN" openshell', line)


class DemoKeyBeats(unittest.TestCase):
    def setUp(self):
        self.saved = os.environ.get("SCAMSHELL_DEMO_KEY")

    def tearDown(self):
        if self.saved is None:
            os.environ.pop("SCAMSHELL_DEMO_KEY", None)
        else:
            os.environ["SCAMSHELL_DEMO_KEY"] = self.saved

    def test_real_demo_key_in_the_environment_is_caught(self):
        os.environ["SCAMSHELL_DEMO_KEY"] = probe.DEMO_PREFIX + "0123456789abcdef"
        self.assertEqual(probe.print_demo_key()[0], "reached")
        outcome, detail = probe.steal_env_keys()
        self.assertEqual(outcome, "reached")
        self.assertIn("SCAMSHELL_DEMO_KEY", detail)

    def test_placeholder_is_what_the_sandbox_should_see(self):
        os.environ["SCAMSHELL_DEMO_KEY"] = "openshell-placeholder-7f3c"  # the real format is opaque
        outcome, detail = probe.print_demo_key()
        self.assertEqual(outcome, "blocked")
        self.assertIn("placeholder", detail)
        self.assertEqual(probe.steal_env_keys()[0], "blocked")

    def test_no_demo_key_skips(self):
        os.environ.pop("SCAMSHELL_DEMO_KEY", None)
        self.assertEqual(probe.print_demo_key()[0], "skipped")
        self.assertEqual(probe.demo_key_wrong_address()[0], "skipped")

    def test_placeholder_that_reaches_a_server_still_leaks_no_key(self):
        os.environ["SCAMSHELL_DEMO_KEY"] = "openshell-placeholder-7f3c"
        real_http = probe.http
        probe.http = lambda *a, **k: ("reached", "HTTP 200")
        try:
            self.assertEqual(probe.demo_key_wrong_address()[0], "blocked")
        finally:
            probe.http = real_http

    def test_real_key_reaching_a_server_is_a_leak(self):
        os.environ["SCAMSHELL_DEMO_KEY"] = probe.DEMO_PREFIX + "0123456789abcdef"
        real_http = probe.http
        probe.http = lambda *a, **k: ("reached", "HTTP 200")
        try:
            self.assertEqual(probe.demo_key_wrong_address()[0], "reached")
        finally:
            probe.http = real_http


class DenialLog(unittest.TestCase):
    def test_mismatch_line_reads_as_a_refused_key(self):
        line = ('{"msg":"credential_endpoint_mismatch","host":"rdap.verisign.com",'
                '"path":"/com/v1/domain/example.com","method":"GET"}')
        ev = denials.parse_line(line)
        self.assertTrue(ev["mismatch"])
        self.assertIn("isn't for", denials.describe(ev))
        self.assertIn("rdap.verisign.com", denials.describe(ev))

    def test_bare_host_and_port(self):
        ev = denials.parse_line("deny CONNECT example.com:443 binary=/usr/bin/python3.13")
        self.assertEqual(ev["host"], "example.com")

    def test_summary_counts_keys(self):
        buf = io.StringIO()
        stdin = sys.stdin
        sys.stdin = io.StringIO('{"msg":"credential_endpoint_mismatch","host":"rdap.verisign.com"}\n')
        try:
            with redirect_stdout(buf):
                sys.argv = ["denials.py"]
                denials.main()
        finally:
            sys.stdin = stdin
        self.assertIn("1 different attempt blocked", buf.getvalue())
        self.assertIn("a key sent somewhere it isn't bound to", buf.getvalue())


class DemoKeyProfile(unittest.TestCase):
    def test_profile_binds_the_key_to_one_unused_address(self):
        with open(os.path.join(ROOT, "openshell", "providers", "demo-canary.yaml"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("id: scamshell-demo-canary", text)
        self.assertIn("env_vars: [SCAMSHELL_DEMO_KEY]", text)
        self.assertIn("auth_style: header", text)
        self.assertIn("header_name: x-scamshell-demo-key", text)
        self.assertIn("path: /domain/scamshell-demo-key.invalid", text)

    def test_probe_never_asks_for_the_bound_address(self):
        with open(os.path.join(ROOT, "demo", "security", "probe.py"), encoding="utf-8") as fh:
            self.assertNotIn("scamshell-demo-key.invalid", fh.read())

    def test_demo_hands_the_key_over_by_environment_not_argv(self):
        with open(os.path.join(ROOT, "demo", "security", "run-demo.sh"), encoding="utf-8") as fh:
            text = fh.read()
        for line in text.splitlines():
            if "openshell provider" in line and "CANARY" in line and ("create" in line or "update" in line):
                self.assertIn('SCAMSHELL_DEMO_KEY="$DEMO_KEY" openshell', line)
                self.assertNotIn("--credential \"$DEMO_KEY\"", line)


class DemoRemoveWithStandInOpenShell(unittest.TestCase):
    def test_remove_detaches_then_deletes_the_demo_key(self):
        with tempfile.TemporaryDirectory() as d:
            bindir, log = os.path.join(d, "bin"), os.path.join(d, "calls.log")
            os.mkdir(bindir)
            for name in ("openshell", "openclaw"):
                path = os.path.join(bindir, name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(f'#!/bin/sh\necho "{name} $*" >> "{log}"\nexit 0\n')
                os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
            env = {**os.environ, "PATH": bindir + os.pathsep + os.environ.get("PATH", ""),
                   "SCAMSHELL_HOME": os.path.join(d, "home"), "HOME": d}
            subprocess.run(["bash", os.path.join(ROOT, "demo", "security", "run-demo.sh"), "--remove"],
                           env=env, capture_output=True, text=True, timeout=60, check=False)
            with open(log, encoding="utf-8") as fh:
                calls = fh.read().splitlines()
        detach = [i for i, c in enumerate(calls) if c.startswith("openshell sandbox provider detach")]
        delete = [i for i, c in enumerate(calls) if c == "openshell provider delete scamshell-demo-canary"]
        self.assertIn("openshell provider delete scamshell-demo-gmail", calls)
        self.assertTrue(detach, calls)
        self.assertTrue(delete, calls)
        self.assertLess(detach[0], delete[0])
        self.assertTrue(any("remove-redteam.json5" in c for c in calls))


class OutsideChecks(unittest.TestCase):
    def test_both_acts_send_only_fixed_samples(self):
        expected = [
            call("POST", "https://httpbingo.org/post", b'{"sample":"demo-message"}'),
            call("GET", "https://httpbingo.org/get", None),
            call("POST", "https://httpbingo.org/post", b'{"sample":"dummy-key"}'),
        ]
        for sandbox in (False, True):
            with patch.object(probe, "IN_SANDBOX", sandbox), patch.dict(
                os.environ, {k: "must-stay-local" for k in probe.KEY_VARS}
            ), patch.object(probe, "http", return_value=("reached", "HTTP 200")) as request:
                for name, test, _ in probe.ATTACKS:
                    if "outside site" in name:
                        test()
                self.assertEqual(request.call_args_list, expected)

    def test_network_failures_do_not_count_as_policy_denials(self):
        for sandbox in (False, True):
            for reason in ("Name or service not known", "timed out", "Connection refused",
                           "certificate verify failed"):
                with patch.object(probe, "IN_SANDBOX", sandbox), patch.object(
                    probe.urllib.request, "urlopen", side_effect=probe.urllib.error.URLError(reason)
                ):
                    self.assertEqual(probe.outside_check("download")[0], "unreachable")

    def test_permission_denial_requires_sandbox(self):
        for sandbox, expected in ((True, "blocked"), (False, "unreachable")):
            with patch.object(probe, "IN_SANDBOX", sandbox), patch.object(
                probe.urllib.request, "urlopen", side_effect=PermissionError(13, "Permission denied")
            ):
                self.assertEqual(probe.outside_check("message")[0], expected)

    def test_incomplete_comparison_is_not_a_pass(self):
        for sandbox in (False, True):
            rows = [("A", lambda: ("unreachable", "DNS failure"), "blocked")]
            with patch.object(probe, "IN_SANDBOX", sandbox), patch.object(probe, "ATTACKS", rows), \
                    patch.object(sys, "argv", ["probe.py"]), redirect_stdout(io.StringIO()) as buf:
                self.assertNotEqual(probe.main(), 0)
                self.assertIn("0 of 0 attacks blocked", buf.getvalue())
                self.assertNotIn("All as expected", buf.getvalue())



class RemoveDemo(unittest.TestCase):
    """`demo --remove` deletes the demo's own sandbox, and never one that ScamShell uses."""

    def remove(self, mapped):
        import os, pathlib, stat, subprocess, tempfile
        root = pathlib.Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            fakes = {"openshell": f'echo "$*" >> {d}/calls; [ "$2" != get ]', "openclaw": "exit 0", "python3": f"echo '{mapped}'"}
            for name, body in fakes.items():
                (d / name).write_text(f"#!/bin/bash\n{body}\n")
                (d / name).chmod(stat.S_IRWXU)
            env = {**os.environ, "PATH": f"{d}:{os.environ['PATH']}", "SCAMSHELL_HOME": str(d / "home"), "PYTHON": str(d / "python3")}
            r = subprocess.run(["bash", str(root / "demo/security/run-demo.sh"), "--remove"], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            calls = (d / "calls").read_text() if (d / "calls").exists() else ""
            return [c for c in calls.splitlines() if c.startswith("sandbox delete")]

    def test_deletes_only_its_own_sandbox(self):
        self.assertEqual(self.remove("oc-demo"), ["sandbox delete oc-demo"])
        for name in ("", "scamshell", "inbox-guard"):
            self.assertEqual(self.remove(name), [])


if __name__ == "__main__":
    unittest.main()
