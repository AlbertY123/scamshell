"""Tests for sender memory, the check log, Family Circle and the digest numbers."""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import memory  # noqa: E402
from scamcheck import state  # noqa: E402


class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["SCAMSHELL_STATE"] = os.path.join(self.tmp.name, "state")
        self.family = os.path.join(self.tmp.name, "family.json")
        os.environ["SCAMSHELL_FAMILY"] = self.family

    def tearDown(self):
        os.environ.pop("SCAMSHELL_STATE", None)
        os.environ.pop("SCAMSHELL_FAMILY", None)
        self.tmp.cleanup()

    def test_sender_memory_matches_number_formats(self):
        self.assertFalse(state.sender_info("+61 412 345 678")["seen_before"])
        state.record("red", "road-toll", sender="+61412345678")
        info = state.sender_info("0412 345 678")
        self.assertTrue(info["seen_before"])
        self.assertEqual(info["verdicts"], {"red": 1})
        self.assertEqual(info["playbooks"], {"road-toll": 1})

    def test_no_message_content_or_raw_ids_stored(self):
        state.record("red", "parcel-fee", channel="telegram", person="telegram:555", sender="scam@bad.example")
        d = state.state_dir()
        blob = ""
        for name in ("checks.jsonl", "senders.json"):
            with open(os.path.join(d, name), encoding="utf-8") as fh:
                blob += fh.read()
        self.assertNotIn("555", blob.replace('"ts"', ""))
        self.assertNotIn("bad.example", blob)

    def test_digest_counts(self):
        now = 1_800_000_000
        state.record("red", "parcel-fee", person="a", now=now - 3600)
        state.record("red", "parcel-fee", person="b", acted=True, now=now - 7200)
        state.record("amber", "bank-impersonation", person="a", now=now - 86400)
        state.record("green", None, person="a", now=now - 100)
        state.record("red", "gift-card", now=now - 30 * 86400)  # outside the week
        dg = state.digest(7, now=now)
        self.assertEqual((dg["checks"], dg["red"], dg["amber"], dg["green"]), (4, 2, 1, 1))
        self.assertEqual(dg["top_scams"][0], {"playbook": "parcel-fee", "count": 2})
        self.assertEqual(dg["people_helped"], 2)
        self.assertEqual(dg["times_someone_had_already_acted"], 1)
        self.assertEqual(dg["watch_for"]["playbook"], "parcel-fee")

    def test_digest_with_nothing_still_has_a_tip(self):
        dg = state.digest(7)
        self.assertEqual(dg["checks"], 0)
        self.assertTrue(dg["watch_for"]["tip"])

    def test_family_lookup(self):
        with open(self.family, "w", encoding="utf-8") as fh:
            json.dump({"channel": "telegram", "members": [
                {"name": "Albert", "id": "111", "role": "guardian"},
                {"name": "Mum", "id": "222", "role": "protected", "share_alerts": True},
                {"name": "Dad", "id": "333", "role": "protected", "share_alerts": False},
            ]}, fh)
        mum = state.family_lookup("telegram:222")
        self.assertTrue(mum["share_alerts"])
        self.assertEqual([g["to"] for g in mum["guardians"]], ["111"])
        self.assertEqual(state.family_lookup("333")["guardians"], [])
        self.assertFalse(state.family_lookup("999")["in_family"])

    def test_family_missing_file(self):
        self.assertFalse(state.family_lookup("1")["in_family"])

    def test_cli_round_trip(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            memory.main(["record", "--verdict", "red", "--playbook", "hi-mum", "--sender", "+61400111222", "--acted", "no"])
            memory.main(["sender", "0400 111 222"])
        lines = [json.loads(l) for l in buf.getvalue().splitlines()]
        self.assertFalse(lines[0]["stored"]["acted"])
        self.assertEqual(lines[1]["times"], 1)

    def test_forget(self):
        state.record("red", "hi-mum", sender="x@y.example")
        state.forget_all()
        self.assertFalse(state.sender_info("x@y.example")["seen_before"])


if __name__ == "__main__":
    unittest.main()
