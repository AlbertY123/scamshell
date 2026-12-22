"""Contract tests for the isolation boundary. No gateway, QR libraries or keys needed."""
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "skills/scam-check/scripts")]
import quarantine
import quarantine_worker as worker
from scamcheck import bridge, core, intel, privacy


RAW = "https://user:password@mum.auspost.example.com.au:8443/pay/Mum?a=private@example.org&token=secret#pin"
DOMAIN = "example.com.au"


class QuarantineTests(unittest.TestCase):
    def test_privacy_boundary(self):
        result = worker.inspect_link(RAW)
        self.assertEqual(result["domain"], DOMAIN)
        self.assertEqual(set(result["removed"]), {"credentials", "subdomain", "port", "path", "query", "fragment"})
        self.assertIn("brand_in_wrong_domain", [f["id"] for f in result["findings"]])
        for secret in ("password", "8443", "mum", "private", "secret", "pin", "auspost."):
            self.assertNotIn(secret, json.dumps(result))

    def test_suffix_cases(self):
        for host, expected in (("a.example.co.uk", "example.co.uk"), ("a.b.ck", "a.b.ck"),
                               ("x.www.ck", "www.ck"), ("x.city.kawasaki.jp", "city.kawasaki.jp"),
                               ("x.école.fr", "xn--cole-9oa.fr"), ("hello.example.com.", "example.com")):
            self.assertEqual(privacy.export_domain("https://" + host), expected, host)

    def test_never_export(self):
        for link in ("file:///etc/hosts", "mailto:me@example.com", "http://localhost", "http://127.0.0.1/",
                     "https://[::1]", "https://192.168.1.2", "https://a.local", "https://a.invalid",
                     "https://private.github.io", "https://co.uk", "https://user@secret@example.com",
                     "https://foo%40x.com", "https://wrong.com\\@test.com", "https://a.com:99999",
                     "https://a.0412345678.com", "https://a.com\nb", "https://a..com", "https://[bad"):
            self.assertEqual(privacy.export_domain(link), "", link)

    def test_worker_refuses_non_domains(self):
        with patch.object(intel, "_request") as network:
            for value in [RAW, "x.example.com", "fake.com?secret", "example.com/#x", "u@example.com", "", 12]:
                with self.assertRaises(ValueError):
                    intel.lookup_all([value])
            network.assert_not_called()

    def test_only_domains_in_outbound_request(self):
        def fake(method, url, data=None, headers=None):
            if "rdap.org" in url:
                self.assertEqual(url, "https://rdap.org/domain/" + DOMAIN)
                return 200, {"events": []}, ""
            if "urlhaus" in url:
                self.assertTrue(url.endswith("/v1/host/"))
                self.assertEqual(data, b"host=example.com.au")
                return 200, {"query_status": "ok", "urls": [{"url_status": "offline"}]}, ""
            entries = json.loads(data)["threatInfo"]["threatEntries"]
            self.assertEqual(entries, [{"url": "https://example.com.au/"}, {"url": "http://example.com.au/"}])
            return 200, {}, ""
        with patch.dict(os.environ, URLHAUS_AUTH_KEY="test", GOOGLE_SAFE_BROWSING_API_KEY="test"), \
                patch.object(intel, "_request", side_effect=fake) as net:
            result = intel.lookup_all([DOMAIN, DOMAIN])
            self.assertEqual(net.call_count, 3)
            self.assertFalse(result[DOMAIN]["listed"])

    def test_multiple_and_non_url_codes(self):
        with patch.object(worker, "decode_image", return_value=["WIFI:S:https://secret.com;P:abc;;",
                                                              "tel:123", RAW, "https://127.0.0.1"]):
            items = worker.inspect_request({"qr": "AA=="})
        self.assertEqual([i.get("domain") for i in items], [None, None, DOMAIN, None])
        self.assertNotIn("secret", json.dumps(items))
        self.assertEqual(core.qr_report({"items": [], "status": "ok"})["rule_hint"], "amber")

    def test_no_lookup_when_quarantine_fails(self):
        with patch.object(quarantine, "worker", side_effect=RuntimeError), patch.object(quarantine, "invoke") as run:
            with self.assertRaises(RuntimeError):
                quarantine.process(b"{}\n")
            run.assert_not_called()
        with patch.object(bridge, "request", return_value=bridge.UNAVAILABLE), patch.object(intel, "_request") as net:
            report = core.check_text(RAW, online=True)
            self.assertEqual(report["lookups"]["quarantine"], "unavailable")
            net.assert_not_called()

    def test_no_lookup_when_disabled_or_withheld(self):
        with patch.object(bridge, "request") as relay:
            core.check_text(RAW)
            relay.assert_not_called()
        with patch.object(quarantine, "worker") as created, \
                patch.object(quarantine, "invoke", return_value=[{"kind": "non_web"}]):
            self.assertFalse(quarantine.process(b"{}\n")["results"])
            self.assertEqual(created.call_count, 1)

    def test_check_effective_policy_before_input(self):
        policy = {"process": {"run_as_user": "sandbox"}, "landlock": {"compatibility": "hard_requirement"},
                  "filesystem_policy": {"read_write": ["/sandbox", "/tmp"]}}
        with patch.object(quarantine, "describe", return_value={"phase": "Ready", "policy": policy}), \
                patch.object(quarantine, "shell", return_value=b'{"providers":[]}') as cli:
            quarantine.verify("q", True, [])
            policy["network_policies"] = {"unexpected": {}}
            with self.assertRaises(RuntimeError):
                quarantine.verify("q", True, [])
            del policy["network_policies"]
            cli.return_value = b'{"providers":[{"name":"not-allowed"}]}'
            with self.assertRaises(RuntimeError):
                quarantine.verify("q", True, [])

    def test_recovery_does_not_restart_paused_agents(self):
        condition = {"type": "Ready", "reason": "ControlSupervisorExited"}
        state = {"phase": "Stopped", "conditions": [condition]}
        self.assertFalse(quarantine.supervisor_lost(state))
        state["phase"] = "Error"
        self.assertTrue(quarantine.supervisor_lost(state))
        condition["reason"] = "ConfigurationRejected"
        self.assertFalse(quarantine.supervisor_lost(state))

    def test_disposal_before_lookup(self):
        events = []
        def shell(action, *args, **kwargs):
            name = args[args.index("--name") + 1] if action == "create" else args[0]
            events.append((action, name))

        def invoke(name, mode, data):
            if mode == "inspect":
                return [worker.inspect_link(RAW)] * 2
            self.assertEqual(json.loads(data), [DOMAIN])
            return {DOMAIN: {}}

        with patch.object(quarantine, "shell", shell), patch.object(quarantine, "invoke", invoke), \
                patch.object(quarantine, "verify"), patch.object(quarantine, "removed", return_value=True):
            quarantine.process(b"{}\n")
        first = events[0][1]
        self.assertRegex(first, r"^quarantine-[0-9a-f]{8}$")
        second = first.replace("quarantine-", "reputation-")
        self.assertEqual(events, [("create", first), ("delete", first), ("create", second), ("delete", second)])

    def test_batch_does_not_mix_evidence(self):
        reports = [core.check_text(RAW), core.check_text("https://example.org/"), core.check_text("Hello")]
        response = {"status": "ok", "items": [worker.inspect_link(RAW), worker.inspect_link("https://example.org/")],
                    "results": {DOMAIN: {"flagged": True, "listed": False, "rdap": "ok", "age_days": 500,
                                         "safe_browsing": "ok", "urlhaus": "no_key"}}}
        with patch.object(bridge, "request", return_value=response) as relay:
            core.enrich_batch(reports)
            self.assertEqual(relay.call_count, 1)
        self.assertEqual([r["verdict_floor"] for r in reports], ["red", "none", "none"])
        self.assertNotIn(DOMAIN, str(reports[1]["lookups"]))

    def test_no_unsafe_result_from_worker(self):
        with patch.object(quarantine, "worker") as created, \
                patch.object(quarantine, "invoke", return_value=[{"kind": "web", "domain": RAW}]):
            with self.assertRaises(ValueError):
                quarantine.process(b"{}\n")
            self.assertEqual(created.call_count, 1)
