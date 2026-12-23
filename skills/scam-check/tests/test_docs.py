"""Every relative link and image in the docs must point at something that exists."""
import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]


def anchor(heading):
    text = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return text.replace(" ", "-")


class Docs(unittest.TestCase):
    def test_links_resolve(self):
        pages = [p for p in ROOT.rglob("*.md") if ".git" not in p.parts]
        self.assertTrue(pages)
        broken = []
        for page in pages:
            text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.S)
            links = re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'src="([^"]+)"', text)
            for link in links:
                if re.match(r"[a-z]+:", link):
                    continue
                path, _, frag = link.partition("#")
                target = (page.parent / path).resolve() if path else page
                if not target.exists():
                    broken.append(f"{page.relative_to(ROOT)}: {link}")
                elif frag and target.suffix == ".md":
                    heads = re.findall(r"^#+ (.+)$", target.read_text(encoding="utf-8"), flags=re.M)
                    if frag not in map(anchor, heads):
                        broken.append(f"{page.relative_to(ROOT)}: {link}")
        self.assertEqual(broken, [])

    def test_every_listed_command_exists(self):
        shown = subprocess.run(["bash", str(ROOT / "scamshell")], capture_output=True, text=True).stdout
        script = (ROOT / "scamshell").read_text(encoding="utf-8")
        for name in set(re.findall(r"^\s+\./scamshell ([a-z-]+)", shown, flags=re.M)):
            self.assertRegex(script, rf"\n    {name}\)", name)


if __name__ == "__main__":
    unittest.main()
