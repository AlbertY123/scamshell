"""patch_config in ./scamshell, against a fake `openclaw` that answers the way 2026.12 does."""
from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
NEEDED = ["run_t", "gateway_up", "wait_gateway", "patch_config", "patch_landed"]

PERSISTED = ("Gateway owning ~/.openclaw on local port 18789 could not complete config.patch for config: "
             "config.patch persisted and updated the active Gateway, but a recovery restart is required; "
             "wait for the Gateway to restart, then run config.get to confirm the active revision. | UNAVAILABLE")

FAKE = r'''#!/usr/bin/env bash
# Fake openclaw. STATE dir holds: patch_rc, patch_out, saved (what config get prints),
# down (health fails until a gateway restart), calls (log).
S="$FAKE_STATE"; echo "$*" >>"$S/calls"
case "$1 $2" in
  "config patch") cat "$S/patch_out" 2>/dev/null; exit "$(cat "$S/patch_rc")" ;;
  "config get") [ -f "$S/saved" ] && { cat "$S/saved"; exit 0; }; exit 1 ;;
  "config validate") exit 0 ;;
  "gateway restart") rm -f "$S/down"; exit 0 ;;
esac
if [ "$1" = health ]; then [ -f "$S/down" ] && exit 1; exit 0; fi
exit 0
'''


def functions() -> str:
    src = open(os.path.join(ROOT, "scamshell"), encoding="utf-8").read()
    out = []
    for name in NEEDED:
        m = re.search(rf"^{name}\(\) \{{.*?^\}}\n", src, re.S | re.M)
        assert m, name
        out.append(m.group(0))
    return "\n".join(out)


class PatchConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state)
        bindir = os.path.join(self.tmp.name, "bin")
        os.makedirs(bindir)
        fake = os.path.join(bindir, "openclaw")
        with open(fake, "w") as fh:
            fh.write(FAKE)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        self.env = dict(os.environ, FAKE_STATE=self.state, PATH=bindir + os.pathsep + os.environ["PATH"])

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, text):
        with open(os.path.join(self.state, name), "w") as fh:
            fh.write(text)

    def run_patch(self, expected="scamshell-sandbox:new"):
        log = os.path.join(self.tmp.name, "patch.log")
        # wait_gateway polls for minutes; here one look at the fake gateway is enough.
        script = (f'D=""; N=""\n{functions()}\nwait_gateway() {{ gateway_up; }}\nsleep() {{ :; }}\n'
                  f'patch_config /dev/null "{log}" plugins.entries.openshell.config.from "{expected}"; rc=$?\n'
                  'echo "rc=$rc partial=$PATCH_PARTIAL"\n')
        p = subprocess.run(["bash", "-c", script], env=self.env, capture_output=True, text=True, timeout=60)
        calls = open(os.path.join(self.state, "calls")).read() if os.path.exists(os.path.join(self.state, "calls")) else ""
        return p.stdout, calls

    def test_plain_success(self):
        self.put("patch_rc", "0")
        out, _ = self.run_patch()
        self.assertIn("rc=0", out)

    def test_persisted_then_restart_counts_when_the_new_settings_read_back(self):
        self.put("patch_rc", "1"); self.put("patch_out", PERSISTED)
        self.put("saved", '"scamshell-sandbox:new"')
        out, calls = self.run_patch()
        self.assertIn("rc=0 partial=1", out)
        self.assertIn("config get plugins.entries.openshell.config.from", calls)

    def test_persisted_but_old_value_is_a_failure(self):
        self.put("patch_rc", "1"); self.put("patch_out", PERSISTED)
        self.put("saved", '"scamshell-sandbox:old"')
        out, _ = self.run_patch()
        self.assertIn("rc=1 partial=1", out)

    def test_gateway_that_doesnt_come_back_gets_restarted(self):
        self.put("patch_rc", "1"); self.put("patch_out", PERSISTED)
        self.put("saved", '"scamshell-sandbox:new"'); self.put("down", "")
        out, calls = self.run_patch()
        self.assertIn("gateway restart", calls)
        self.assertIn("rc=0", out)

    def test_a_real_refusal_is_still_a_failure(self):
        self.put("patch_rc", "1"); self.put("patch_out", "Error: invalid config at agents.list")
        self.put("saved", '"scamshell-sandbox:new"')
        out, calls = self.run_patch()
        self.assertIn("rc=1 partial=0", out)
        self.assertNotIn("config get", calls)


if __name__ == "__main__":
    unittest.main()
