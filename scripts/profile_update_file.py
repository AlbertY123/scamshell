#!/usr/bin/env python3
"""Make an OpenShell profile file ready for `openshell profile update`.

OpenShell only accepts an update to a custom provider profile when the file
carries the profile's current non-zero resource_version, which it hands out in
`openshell profile export ID -o json`. ScamShell's own profile files don't carry
one (it changes every time the profile is saved), so this copies the repo file
and adds the resource_version at the same place the export has it.

Usage: profile_update_file.py EXPORT.json PROFILE.yaml OUT.yaml
Exit 0: OUT.yaml written. Exit 2: no usable resource_version in the export.
Standard library only, so it runs without PyYAML.
"""
import json
import re
import sys


def find_rv(node, path=()):
    """Return (path, value) of the first non-zero resource_version, breadth first."""
    queue = [(node, path)]
    while queue:
        cur, p = queue.pop(0)
        if isinstance(cur, dict):
            for key in ("resource_version", "resourceVersion"):
                val = cur.get(key)
                if val not in (None, "", 0, "0"):
                    return p, val
            for k, v in cur.items():
                if isinstance(v, (dict, list)):
                    queue.append((v, p + (k,)))
        elif isinstance(cur, list):
            for v in cur:
                if isinstance(v, (dict, list)):
                    queue.append((v, p))
    return None, None


def profile_root(node):
    """The export may wrap the profile (e.g. {"profile": {...}}); find the profile object."""
    queue = [node]
    while queue:
        cur = queue.pop(0)
        if isinstance(cur, dict):
            if "id" in cur and any(k in cur for k in ("endpoints", "credentials", "display_name", "displayName")):
                return cur
            queue += [v for v in cur.values() if isinstance(v, (dict, list))]
        elif isinstance(cur, list):
            queue += [v for v in cur if isinstance(v, (dict, list))]
    return node


def scalar(val):
    text = str(val)
    return text if re.fullmatch(r"[0-9]+", text) else json.dumps(text)


def main(argv):
    if len(argv) != 4:
        print(__doc__.strip().splitlines()[-3], file=sys.stderr)
        return 1
    export_path, profile_path, out_path = argv[1:]
    try:
        with open(export_path, encoding="utf-8") as fh:
            exported = json.load(fh)
    except (OSError, ValueError) as err:
        print(f"couldn't read the exported profile: {err}", file=sys.stderr)
        return 2
    path, val = find_rv(profile_root(exported))
    if path is None:
        print("the exported profile has no resource_version", file=sys.stderr)
        return 2
    if len(path) > 1:
        print(f"resource_version is nested too deep to place: {'.'.join(path)}", file=sys.stderr)
        return 2

    with open(profile_path, encoding="utf-8") as fh:
        lines = [ln for ln in fh.read().splitlines()
                 if not re.match(r"\s*resource_?[vV]ersion\s*:", ln)]
    rv_line = f"resource_version: {scalar(val)}"

    if not path:  # top level
        lines.append(rv_line)
    else:
        parent = path[0]
        top = re.compile(rf"^{re.escape(parent)}\s*:\s*$")
        at = next((i for i, ln in enumerate(lines) if top.match(ln)), None)
        if at is None:
            lines += [f"{parent}:", "  " + rv_line]
        else:
            lines.insert(at + 1, "  " + rv_line)

    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
