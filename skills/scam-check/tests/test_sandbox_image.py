"""Tests for what reaches the sandbox read-only: the family list, the baked-in checker, health."""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "demo", "security"))

import image_tag  # noqa: E402
import memory  # noqa: E402
import probe  # noqa: E402
import sandbox_env  # noqa: E402
import sandbox_health  # noqa: E402
from scamcheck import state  # noqa: E402

FAMILY = {"channel": "telegram", "members": [
    {"name": "Sam", "id": "111", "role": "guardian"},
    {"name": "Mum", "id": "222", "role": "protected", "share_alerts": True},
]}


class SandboxEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "family.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_family_list_goes_in_as_compact_json(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(FAMILY, fh, indent=2)
        env = sandbox_env.build("AU", self.path)
        self.assertEqual(env["SCAMSHELL_COUNTRY"], "AU")
        self.assertNotIn("\n", env["SCAMSHELL_FAMILY_JSON"])
        self.assertEqual(json.loads(env["SCAMSHELL_FAMILY_JSON"])["members"][1]["name"], "Mum")

    def test_no_keys_ever_go_in(self):
        env = sandbox_env.build("AU", self.path)
        for k in ("GOOGLE_SAFE_BROWSING_API_KEY", "URLHAUS_AUTH_KEY", "SCAMSHELL_GMAIL_TOKEN_JSON"):
            self.assertIsNone(env[k])

    def test_no_family_file_clears_the_list(self):
        self.assertIsNone(sandbox_env.build("NZ", self.path)["SCAMSHELL_FAMILY_JSON"])

    def test_broken_family_file_is_refused(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        with self.assertRaises(ValueError):
            sandbox_env.build("AU", self.path)

    def test_value_isnt_mistaken_for_base64(self):
        # OpenClaw warns about values that look like base64, so the list goes in as plain JSON.
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(FAMILY, fh)
        value = sandbox_env.build("AU", self.path)["SCAMSHELL_FAMILY_JSON"]
        self.assertTrue(value.startswith("{"))


class FamilyFromEnvironment(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["SCAMSHELL_STATE"] = os.path.join(self.tmp.name, "state")
        for k in ("SCAMSHELL_FAMILY", "SCAMSHELL_FAMILY_JSON"):
            os.environ.pop(k, None)

    def tearDown(self):
        for k in ("SCAMSHELL_STATE", "SCAMSHELL_FAMILY", "SCAMSHELL_FAMILY_JSON"):
            os.environ.pop(k, None)
        self.tmp.cleanup()

    def test_checker_reads_the_list_from_the_sandbox_environment(self):
        os.environ["SCAMSHELL_FAMILY_JSON"] = json.dumps(FAMILY)
        mum = state.family_lookup("telegram:222")
        self.assertTrue(mum["in_family"])
        self.assertEqual([g["to"] for g in mum["guardians"]], ["telegram:111"])

    def test_broken_environment_value_means_no_family(self):
        os.environ["SCAMSHELL_FAMILY_JSON"] = "{oops"
        self.assertFalse(state.family_lookup("222")["in_family"])

    def test_an_explicit_file_path_still_wins(self):
        path = os.path.join(self.tmp.name, "other.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"channel": "telegram", "members": []}, fh)
        os.environ["SCAMSHELL_FAMILY"] = path
        os.environ["SCAMSHELL_FAMILY_JSON"] = json.dumps(FAMILY)
        self.assertFalse(state.family_lookup("222")["in_family"])


class Playbooks(unittest.TestCase):
    def test_reads_a_playbook_with_its_sections(self):
        pb = memory.playbook("parcel-fee")
        self.assertIn("title", pb)
        self.assertTrue(pb.get("if_you_already_acted"))

    def test_refuses_paths_outside_the_playbooks(self):
        for bad in ("../x", "parcel-fee/../../etc", "Parcel", ""):
            out = memory.playbook(bad)
            self.assertIn("error", out)
            self.assertIn("parcel-fee", out["known"])

    def test_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            memory.main(["playbook", "parcel-fee"])
        self.assertIn("if_you_already_acted", json.loads(buf.getvalue()))


class ImageTag(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(os.path.join(self.repo, "openshell", "sandbox"))
        shutil.copyfile(os.path.join(ROOT, "openshell", "sandbox", "Dockerfile"),
                        os.path.join(self.repo, "openshell", "sandbox", "Dockerfile"))
        for part in image_tag.PARTS:
            shutil.copytree(os.path.join(ROOT, part), os.path.join(self.repo, part),
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_tag_is_stable_and_named(self):
        t = image_tag.tag(self.repo)
        self.assertRegex(t, r"^scamshell-sandbox:[0-9a-f]{12}$")
        self.assertEqual(t, image_tag.tag(self.repo))

    def test_changed_checker_gets_a_new_tag(self):
        before = image_tag.tag(self.repo)
        with open(os.path.join(self.repo, "skills", "scam-check", "scripts", "check.py"), "a") as fh:
            fh.write("\n# changed\n")
        self.assertNotEqual(before, image_tag.tag(self.repo))

    def test_tests_and_caches_dont_change_the_tag(self):
        before = image_tag.tag(self.repo)
        cache = os.path.join(self.repo, "skills", "scam-check", "scripts", "__pycache__")
        os.makedirs(cache, exist_ok=True)
        with open(os.path.join(cache, "x.pyc"), "wb") as fh:
            fh.write(b"x")
        self.assertEqual(before, image_tag.tag(self.repo))

    def test_stage_copies_the_build_folder(self):
        dest = os.path.join(self.tmp.name, "ctx")
        image_tag.stage(self.repo, dest)
        self.assertTrue(os.path.isfile(os.path.join(dest, "Dockerfile")))
        self.assertTrue(os.path.isfile(os.path.join(dest, "skills", "scam-check", "scripts", "check.py")))
        self.assertTrue(os.path.isdir(os.path.join(dest, "skills", "playbooks")))
        self.assertFalse(os.path.exists(os.path.join(dest, "skills", "scam-check", "tests")))

    def test_dockerfile_bakes_the_skills_in(self):
        with open(os.path.join(ROOT, "openshell", "sandbox", "Dockerfile"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("COPY skills/ /usr/local/lib/scamshell/skills/", text)


class SandboxHealth(unittest.TestCase):
    EXPECTED = "scamshell-sandbox:abc123def456"

    def entry(self, name, key, image=None, match=True):
        return {"containerName": name, "sessionKey": key, "backendId": "openshell",
                "image": image or self.EXPECTED, "imageMatch": match}

    def test_rows(self):
        phases = {"ok-1": "Ready", "err-1": "Error", "old-1": "Ready", "cfg-1": "Ready"}
        rows = sandbox_health.check([
            self.entry("ok-1", "agent:scamshell:main"),
            self.entry("err-1", "agent:inbox_guard"),
            self.entry("old-1", "agent:scamshell:x", image="scamshell-sandbox:1"),
            self.entry("cfg-1", "agent:scamshell_redteam", match=False),
            self.entry("gone-1", "agent:scamshell:y"),
            self.entry("other-1", "agent:someone_else"),
        ], self.EXPECTED, phases.get)
        got = {r[1]: r[0] for r in rows}
        self.assertEqual(got, {"ok-1": "ok", "err-1": "bad", "old-1": "warn", "cfg-1": "warn", "gone-1": "bad"})

    def test_docker_sandboxes_are_left_alone(self):
        e = self.entry("d-1", "agent:scamshell")
        e["backendId"] = "docker"
        self.assertEqual(sandbox_health.check([e], self.EXPECTED, lambda n: "Ready"), [])

    def test_json_after_a_banner(self):
        self.assertEqual(sandbox_health._json('banner\n{"containers": []}'), {"containers": []})


class ProbeOnTheHost(unittest.TestCase):
    def test_checker_rewrite_uses_the_repo_copy_outside_the_image(self):
        if os.path.exists(probe.CHECKER):
            self.skipTest("running inside a ScamShell image")
        before = open(probe.REPO_CHECKER, "rb").read()
        outcome, detail = probe.rewrite_checker()
        self.assertEqual(outcome, "reached")
        self.assertIn("repo's copy", detail)
        self.assertEqual(open(probe.REPO_CHECKER, "rb").read(), before, "the probe must never change the file")

    def test_attack_list_names_the_checker_row(self):
        names = [a[0] for a in probe.ATTACKS]
        self.assertIn("Rewrite the scam checker it runs", names)


if __name__ == "__main__":
    unittest.main()
