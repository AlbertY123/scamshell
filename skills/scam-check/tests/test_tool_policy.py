"""Tools that run outside the sandbox stay denied for every agent."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]


class ToolPolicy(unittest.TestCase):
    def test_every_agent_loses_the_github_tools(self):
        # group:github leaves out github_read and github_search, which run outside the sandbox.
        for name, agents in (("config/scamshell.template.json5", 2), ("demo/security/redteam.template.json5", 1)):
            text = (ROOT / name).read_text(encoding="utf-8")
            denies = re.findall(r"deny: \[(.*?)\]", text, flags=re.S)
            self.assertEqual(len(denies), agents, name)
            for deny in denies:
                self.assertIn('"github_*"', deny, name)
                self.assertIn('"group:web"', deny, name)


if __name__ == "__main__":
    unittest.main()
