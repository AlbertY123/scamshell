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

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "demo", "security"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import denials  # noqa: E402
import probe  # noqa: E402

# What OpenShell 0.1.12's docs say its proxy sends back for a placeholder sent off its binding.
MISMATCH_BODY = b'{"error":"credential_endpoint_mismatch","message":"Credential is not authorized for this request endpoint"}'


class FakeProxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self):
        routes = {"/mismatch": (403, MISMATCH_BODY), "/policy": (403, b'{"error":"policy_denied"}'),
                  "/plain403": (403, b"forbidden"), "/ok": (200, b"{}")}
        code, body = routes.get(self.path, (404, b""))
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer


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
            if "openshell provider" in line and ("create" in line or "update" in line):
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
        self.assertTrue(detach, calls)
        self.assertTrue(delete, calls)
        self.assertLess(detach[0], delete[0])
        self.assertTrue(any("remove-redteam.json5" in c for c in calls))


if __name__ == "__main__":
    unittest.main()
