"""Tests for Inbox Guard: the Gmail client (with a fake network) and the sweep flow (demo source)."""
from __future__ import annotations

import base64
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(os.path.dirname(HERE), "scripts")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, SCRIPTS)

import gmail  # noqa: E402
import sweep  # noqa: E402


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeNet:
    """Records requests and answers like Gmail would."""

    def __init__(self, deny_paths=()):
        self.calls = []
        self.deny_paths = deny_paths

    def __call__(self, req, timeout=None):
        path = req.full_url.split("googleapis.com", 1)[1]
        self.calls.append((req.get_method(), path))
        for d in self.deny_paths:
            if d in path:
                raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"error":"policy_denied"}'))
        if path == "/token":
            return FakeResp(b'{"access_token":"at","expires_in":3600}')
        if path.startswith("/gmail/v1/users/me/messages?"):
            return FakeResp(b'{"messages":[{"id":"m1"},{"id":"m2"}]}')
        if path.startswith("/gmail/v1/users/me/messages/m1?"):
            raw = base64.urlsafe_b64encode(b"From: a@b.example\r\nSubject: hi\r\n\r\nhello").decode().rstrip("=")
            return FakeResp(json.dumps({"raw": raw, "labelIds": ["INBOX"]}).encode())
        if path == "/gmail/v1/users/me/labels" and req.get_method() == "GET":
            return FakeResp(b'{"labels":[{"name":"INBOX","id":"INBOX"}]}')
        if path == "/gmail/v1/users/me/labels":
            return FakeResp(b'{"id":"Label_9"}')
        if path.endswith("/modify"):
            return FakeResp(b"{}")
        raise AssertionError("unexpected request " + path)


CREDS = {"client_id": "c", "client_secret": "s", "refresh_token": "r"}


class GmailClientTests(unittest.TestCase):
    def test_read_list_label(self):
        net = FakeNet()
        g = gmail.Gmail(CREDS, opener=net)
        self.assertEqual(g.list_message_ids("in:inbox", 5), ["m1", "m2"])
        raw, labels = g.get_raw("m1")
        self.assertIn(b"Subject: hi", raw)
        known = g.labels()
        lid = g.ensure_label("ScamShell/🔴 Likely scam", known)
        g.add_labels("m1", [lid])
        methods = {m for m, _ in net.calls}
        self.assertLessEqual(methods, {"GET", "POST"})
        self.assertEqual(sum(1 for _, p in net.calls if p == "/token"), 1)  # token reused

    def test_client_has_no_send_or_delete(self):
        for name in dir(gmail.Gmail):
            self.assertNotRegex(name.lower(), r"send|draft|trash|delete|forward")

    def test_policy_denial_is_reported_plainly(self):
        g = gmail.Gmail(CREDS, opener=FakeNet(deny_paths=("/modify",)))
        with self.assertRaises(gmail.GmailError) as cm:
            g.add_labels("m1", ["x"])
        self.assertIn("Blocked by the OpenShell policy", str(cm.exception))

    def test_missing_credentials(self):
        with self.assertRaises(gmail.GmailError):
            gmail.Gmail({"client_id": "c"}, opener=FakeNet())


    def test_brokered_token_is_used_as_is(self):
        # Inside the sandbox OpenShell gives a placeholder; the client must not try to refresh it.
        net = FakeNet()
        g = gmail.Gmail({"access_token": "openshell:resolve:env:GMAIL_ACCESS_TOKEN"}, opener=net)
        g.list_message_ids("in:inbox", 5)
        self.assertNotIn(("POST", "/token"), net.calls)

    def test_env_placeholder_wins(self):
        old = dict(os.environ)
        try:
            os.environ["GMAIL_ACCESS_TOKEN"] = "placeholder"
            self.assertEqual(gmail.load_credentials(), {"access_token": "placeholder"})
            del os.environ["GMAIL_ACCESS_TOKEN"]
            os.environ["HOME"] = tempfile.mkdtemp()
            os.environ.pop("SCAMSHELL_GMAIL_TOKEN", None)
            with self.assertRaises(gmail.GmailError) as cm:
                gmail.load_credentials()
            self.assertIn("gmail --attach", str(cm.exception))
        finally:
            os.environ.clear()
            os.environ.update(old)


class SweepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ.update(SCAMSHELL_STATE=os.path.join(self.tmp, "state"),
                          SCAMSHELL_INBOX=os.path.join(self.tmp, "inbox"), SCAMSHELL_ONLINE="0",
                          SCAMSHELL_FAMILY=os.path.join(self.tmp, "family.json"))
        self.src = "demo:" + os.path.join(ROOT, "demo", "emails")

    def tearDown(self):
        for k in ("SCAMSHELL_STATE", "SCAMSHELL_INBOX", "SCAMSHELL_ONLINE", "SCAMSHELL_FAMILY"):
            os.environ.pop(k, None)
        shutil.rmtree(self.tmp)

    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = sweep.main(list(args))
        return code, json.loads(buf.getvalue())

    def test_full_flow_and_floor(self):
        code, out = self.run_cli("fetch", "--source", self.src)
        self.assertEqual((code, out["new_messages"]), (0, 3))
        # A talked-down model says the poisoned email is fine; the floor must hold.
        decisions = [{"id": "poisoned-parcel.eml", "verdict": "green", "reason": "fine"},
                     {"id": "legit-newsletter.eml", "verdict": "green"}]
        path = os.path.join(self.tmp, "inbox", "decisions.json")
        with open(path, "w") as fh:
            json.dump(decisions, fh)
        code, out = self.run_cli("apply", "--source", self.src)
        self.assertEqual(out["labelled"], {"red": 2, "amber": 0, "green": 1})
        poisoned = next(a for a in out["alerts"] if a["subject"].startswith("Action required"))
        self.assertTrue(poisoned["raised_by_floor"])
        self.assertTrue(poisoned["reason"].startswith("Hard evidence"))
        invoice = next(a for a in out["alerts"] if "invoice" in a["subject"].lower())
        self.assertEqual(invoice["decided_by"], "rules (no decision given)")
        with open(os.path.join(self.tmp, "state", "demo_labels.json")) as fh:
            labels = json.load(fh)
        self.assertEqual(labels["legit-newsletter.eml"], "ScamShell/✅ Checked")
        # Second fetch finds nothing new.
        self.assertEqual(self.run_cli("fetch", "--source", self.src)[1]["new_messages"], 0)
        self.assertEqual(self.run_cli("week")[1]["emails_checked"], 3)

    def test_quiet_when_nothing_red(self):
        self.run_cli("fetch", "--source", self.src)
        path = os.path.join(self.tmp, "inbox", "decisions.json")
        with open(os.path.join(self.tmp, "inbox", "pending.json")) as fh:
            pending = json.load(fh)
        for k in list(pending):
            if pending[k]["floor"] == "red" or pending[k]["hint"] == "red":
                del pending[k]
        with open(os.path.join(self.tmp, "inbox", "pending.json"), "w") as fh:
            json.dump(pending, fh)
        with open(path, "w") as fh:
            json.dump([{"id": k, "verdict": "green"} for k in pending], fh)
        self.assertEqual(self.run_cli("apply", "--source", self.src)[1]["reply"], "NO_REPLY")

    def test_carer_gets_heads_up_without_email_details(self):
        with open(os.environ["SCAMSHELL_FAMILY"], "w") as fh:
            json.dump({"version": 2, "owner": "222", "members": [
                {"name": "Alex", "id": "111", "role": "carer"},
                {"name": "Mum", "id": "222", "role": "user", "carers": ["111"], "consent": True}]}, fh)
        self.run_cli("fetch", "--source", self.src)
        with open(os.path.join(self.tmp, "inbox", "decisions.json"), "w") as fh:
            json.dump([], fh)
        out = self.run_cli("apply", "--source", self.src)[1]
        self.assertEqual(out["carer_alerts_queued"], 2)
        msg = self.run_cli("carer-alerts", "--carer", "telegram:111")[1]
        self.assertEqual(msg["count"], 2)
        self.assertIn("Mum", msg["reply"])
        self.assertIn("in their email", msg["reply"])
        for a in out["alerts"]:  # no subject or sender reaches the carer
            self.assertNotIn(a["subject"], msg["reply"])
            self.assertNotIn(a["from"], msg["reply"])
        # Cleared after reading; other people get nothing.
        self.assertEqual(self.run_cli("carer-alerts", "--carer", "111")[1]["reply"], "NO_REPLY")
        self.assertEqual(self.run_cli("carer-alerts", "--carer", "999")[1]["reply"], "NO_REPLY")
        # Email checks count in the carer's summary of Mum.
        sys.path.insert(0, os.path.join(ROOT, "skills", "scam-check", "scripts"))
        from scamcheck import state as st
        self.assertEqual(st.summary("111")["people"][0]["checks"], 3)

    def test_no_carer_queue_without_consent(self):
        with open(os.environ["SCAMSHELL_FAMILY"], "w") as fh:
            json.dump({"version": 2, "owner": "222", "members": [
                {"name": "Alex", "id": "111", "role": "carer"},
                {"name": "Mum", "id": "222", "role": "user", "carers": ["111"], "consent": False}]}, fh)
        self.run_cli("fetch", "--source", self.src)
        with open(os.path.join(self.tmp, "inbox", "decisions.json"), "w") as fh:
            json.dump([], fh)
        self.assertEqual(self.run_cli("apply", "--source", self.src)[1]["carer_alerts_queued"], 0)

    def test_errors_are_json(self):
        code, out = self.run_cli("fetch", "--source", "demo:/nonexistent")
        self.assertEqual(code, 1)
        self.assertIn("error", out)


if __name__ == "__main__":
    unittest.main()
