"""Tests for Family Circle: carer and user accounts, linking, consent, alerts and access."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))

import memory  # noqa: E402
from scamcheck import circle, state  # noqa: E402

ALEX, SAM, MUM, DAD, STRANGER = "111", "444", "222", "333", "999"


def circle_v2():
    return {"version": 2, "channel": "telegram", "owner": MUM, "members": [
        {"name": "Alex", "id": ALEX, "role": "carer"},
        {"name": "Sam", "id": SAM, "role": "carer"},
        {"name": "Mum", "id": MUM, "role": "user", "carers": [ALEX], "consent": True},
        {"name": "Dad", "id": DAD, "role": "user", "carers": [ALEX, SAM], "consent": False},
    ]}


class CircleLogic(unittest.TestCase):
    def test_migrates_old_guardian_file(self):
        old = {"channel": "telegram", "members": [
            {"name": "Sam", "id": "telegram:111", "role": "guardian"},
            {"name": "Mum", "id": "222", "role": "protected", "share_alerts": True},
            {"name": "Dad", "id": "333", "role": "protected"},
        ]}
        new = circle.migrate(old)
        self.assertEqual(new["version"], 2)
        roles = {m["name"]: m["role"] for m in new["members"]}
        self.assertEqual(roles, {"Sam": "carer", "Mum": "user", "Dad": "user"})
        mum = circle.member(new, "222")
        self.assertEqual((mum["carers"], mum["consent"]), (["111"], ["111"]))
        self.assertFalse(circle.member(new, "333")["consent"])

    def test_ids_match_with_or_without_prefix(self):
        d = circle_v2()
        for form in ("222", "telegram:222", "tg:222", " TELEGRAM:222 "):
            self.assertEqual(circle.member(d, form)["name"], "Mum")

    def test_carers_only_with_consent(self):
        d = circle_v2()
        self.assertEqual([c["name"] for c in circle.carers_of(d, MUM)], ["Alex"])
        self.assertEqual(circle.carers_of(d, DAD), [])  # Dad hasn't agreed
        self.assertEqual(circle.carers_of(d, ALEX), [])  # a carer has no carers

    def test_red_alert_goes_to_linked_carer_without_message_content(self):
        out = circle.alert(circle_v2(), MUM, "red", "parcel-fee")
        self.assertEqual(len(out["send"]), 1)
        msg = out["send"][0]
        self.assertEqual(msg["to"], "telegram:" + ALEX)
        self.assertIn("Mum", msg["text"])
        self.assertIn("parcel fee", msg["text"])
        self.assertNotIn("http", msg["text"])

    def test_acted_alert_is_urgent(self):
        out = circle.alert(circle_v2(), MUM, "red", "bank-impersonation", acted=True)
        self.assertTrue(out["send"][0]["text"].startswith("🚨"))
        self.assertIn("call them now", out["send"][0]["text"])

    def test_email_alert_says_email(self):
        out = circle.alert(circle_v2(), MUM, "red", "road-toll", channel="email")
        self.assertIn("in their email", out["send"][0]["text"])

    def test_no_alert_for_amber_green_or_without_consent(self):
        d = circle_v2()
        self.assertEqual(circle.alert(d, MUM, "amber", "prize")["send"], [])
        self.assertEqual(circle.alert(d, MUM, "green")["send"], [])
        no = circle.alert(d, DAD, "red", "hi-mum")
        self.assertEqual(no["send"], [])
        self.assertIn("agreed", no["why"])
        self.assertEqual(circle.alert(d, STRANGER, "red", "hi-mum")["send"], [])
        self.assertEqual(circle.alert(None, MUM, "red")["send"], [])

    def test_access_rules(self):
        d = circle_v2()
        # A carer sees only linked people who agreed.
        a = circle.can_see(d, ALEX)
        self.assertEqual([p["name"] for p in a["people"]], ["Mum"])
        self.assertTrue(circle.can_see(d, ALEX, "mum")["allowed"])
        self.assertFalse(circle.can_see(d, ALEX, "Dad")["allowed"])
        # Sam is linked to Dad only, and Dad hasn't agreed.
        self.assertFalse(circle.can_see(d, SAM)["allowed"])
        # A user sees only themselves.
        self.assertEqual([p["name"] for p in circle.can_see(d, MUM)["people"]], ["Mum"])
        self.assertTrue(circle.can_see(d, MUM, "me")["allowed"])
        self.assertFalse(circle.can_see(d, MUM, "Dad")["allowed"])
        self.assertFalse(circle.can_see(d, MUM, ALEX)["allowed"])
        # Strangers see nothing.
        self.assertFalse(circle.can_see(d, STRANGER)["allowed"])
        self.assertFalse(circle.can_see(None, ALEX)["allowed"])

    def test_lookup_names_who_they_look_after(self):
        d = circle_v2()
        alex = circle.lookup(d, ALEX)
        self.assertEqual(alex["role"], "carer")
        self.assertEqual(alex["looks_after"], [{"name": "Mum"}])
        mum = circle.lookup(d, MUM)
        self.assertEqual(mum["carers"], [{"name": "Alex", "to": "telegram:" + ALEX}])


class CircleWithState(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["SCAMSHELL_STATE"] = os.path.join(self.tmp.name, "state")
        self.family = os.path.join(self.tmp.name, "family.json")
        os.environ["SCAMSHELL_FAMILY"] = self.family
        with open(self.family, "w", encoding="utf-8") as fh:
            json.dump(circle_v2(), fh)

    def tearDown(self):
        os.environ.pop("SCAMSHELL_STATE", None)
        os.environ.pop("SCAMSHELL_FAMILY", None)
        self.tmp.cleanup()

    def _cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            memory.main(list(args))
        return json.loads(buf.getvalue().splitlines()[-1])

    def test_summary_counts_only_allowed_people(self):
        now = 1_800_000_000
        state.record("red", "parcel-fee", person="telegram:" + MUM, now=now - 3600)
        state.record("amber", "prize", person=MUM, now=now - 7200)
        state.record("green", person=MUM, now=now - 86400 * 2)
        state.record("red", "hi-mum", person=DAD, now=now - 3600)
        s = state.summary(ALEX, now=now)
        self.assertTrue(s["allowed"])
        self.assertEqual(len(s["people"]), 1)
        mum = s["people"][0]
        self.assertEqual((mum["name"], mum["checks"], mum["red"], mum["amber"], mum["green"]),
                         ("Mum", 3, 1, 1, 1))
        self.assertEqual(mum["days_since_last_check"], 0)
        self.assertEqual({t["type"] for t in mum["scam_types"]},
                         {circle.plain("parcel-fee"), circle.plain("prize")})
        self.assertFalse(state.summary(ALEX, about="Dad", now=now)["allowed"])
        self.assertFalse(state.summary(STRANGER, now=now)["allowed"])

    def test_cli_alert_and_summary(self):
        out = self._cli("alert", "--person", "telegram:" + MUM, "--verdict", "red", "--playbook", "gift-card")
        self.assertEqual(out["send"][0]["to"], "telegram:" + ALEX)
        self._cli("record", "--verdict", "red", "--playbook", "gift-card", "--person", MUM)
        s = self._cli("summary", "--asker", ALEX, "--about", "Mum")
        self.assertEqual(s["people"][0]["red"], 1)

    def test_follow_up_answer_updates_the_same_check(self):
        state.record("red", "hi-mum", person=MUM, now=1000)
        out = state.record("red", "hi-mum", person=MUM, acted=True, now=2000)
        self.assertTrue(out.get("updated"))
        s = state.summary(ALEX, now=3000)["people"][0]
        self.assertEqual((s["checks"], s["red"], s["acted"]), (1, 1, 1))
        # A much later answer, or a different scam, is a new check.
        self.assertFalse(state.record("red", "hi-mum", person=MUM, acted=False, now=2000 + 7 * 3600).get("updated"))

    def test_forget_person_keeps_others(self):
        state.record("red", "hi-mum", person=MUM)
        state.record("red", "hi-mum", person=DAD)
        self.assertEqual(state.forget_person("telegram:" + MUM), 1)
        with open(self.family, "w", encoding="utf-8") as fh:
            d = circle_v2()
            d["members"][3]["consent"] = True
            json.dump(d, fh)
        self.assertEqual(state.summary(ALEX, about="Mum")["people"][0]["checks"], 0)
        self.assertEqual(state.summary(ALEX, about="Dad")["people"][0]["checks"], 1)


class FamilyCli(unittest.TestCase):
    """scripts/family.py: the host-side tool that setup uses to link people."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = dict(os.environ, SCAMSHELL_FAMILY=os.path.join(self.tmp.name, "family.json"))

    def tearDown(self):
        self.tmp.cleanup()

    def run_family(self, *args, stdin=None):
        return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "family.py"), *args],
                              env=self.env, input=stdin, capture_output=True, text=True)

    def test_add_link_consent_remove(self):
        self.assertEqual(self.run_family("add", "--name", "Alex", "--id", ALEX, "--role", "carer").returncode, 0)
        self.assertEqual(self.run_family("add", "--name", "Mum", "--id", MUM, "--role", "user").returncode, 0)
        self.assertEqual(self.run_family("link", "--carer", ALEX, "--user", MUM, "--consent", "true").returncode, 0)
        d = circle.load(self.env["SCAMSHELL_FAMILY"])
        self.assertEqual([c["name"] for c in circle.carers_of(d, MUM)], ["Alex"])
        self.assertEqual(self.run_family("consent", "--user", MUM, "--value", "false").returncode, 0)
        self.assertEqual(circle.carers_of(circle.load(self.env["SCAMSHELL_FAMILY"]), MUM), [])
        # Can't link the wrong way round, or someone to themselves.
        self.assertNotEqual(self.run_family("link", "--carer", MUM, "--user", ALEX).returncode, 0)
        self.assertNotEqual(self.run_family("link", "--carer", ALEX, "--user", ALEX).returncode, 0)
        self.assertEqual(self.run_family("remove", "--id", ALEX).returncode, 0)
        d = circle.load(self.env["SCAMSHELL_FAMILY"])
        self.assertIsNone(circle.member(d, ALEX))
        self.assertEqual(circle.member(d, MUM)["carers"], [])

    def test_each_carer_needs_their_own_ok(self):
        # Mum agreed to Alex. Linking Sam later must not share with Sam until Mum says so.
        self.run_family("add", "--name", "Alex", "--id", ALEX, "--role", "carer")
        self.run_family("add", "--name", "Sam", "--id", SAM, "--role", "carer")
        self.run_family("add", "--name", "Mum", "--id", MUM, "--role", "user", "--carer", ALEX, "--consent", "true")
        self.assertEqual(self.run_family("link", "--carer", SAM, "--user", MUM).returncode, 0)
        names = lambda: [c["name"] for c in circle.carers_of(circle.load(self.env["SCAMSHELL_FAMILY"]), MUM)]
        self.assertEqual(names(), ["Alex"])
        self.run_family("consent", "--user", MUM, "--carer", SAM, "--value", "true")
        self.assertEqual(names(), ["Alex", "Sam"])
        self.run_family("consent", "--user", MUM, "--carer", ALEX, "--value", "false")
        self.assertEqual(names(), ["Sam"])
        self.run_family("unlink", "--carer", SAM, "--user", MUM)
        self.assertEqual(names(), [])
        listing = self.run_family("list").stdout
        self.assertIn("without their OK", listing)

    def test_pairing_id_from_code(self):
        listing = json.dumps({"channel": "telegram", "requests": [
            {"id": "555", "code": "ABCD1234", "createdAt": "x", "lastSeenAt": "x", "meta": {}}]})
        ok = self.run_family("pairing-id", "--code", "abcd1234", stdin=listing)
        self.assertEqual((ok.returncode, ok.stdout.strip()), (0, "555"))
        self.assertNotEqual(self.run_family("pairing-id", "--code", "NOPE", stdin=listing).returncode, 0)


if __name__ == "__main__":
    unittest.main()
