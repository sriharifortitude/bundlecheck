"""Check that the README's demo output is what bundlecheck prints.

    python3 scripts/check_readme.py CORPUS BUNDLECHECK

Each demo in README.md is a comment `<!-- demo: CASE -->` followed by a ```console block. The
block's first line is the command, run from that conformance case's directory with
$ID set to the conformance suite's signing identity; the rest is what it must print.
"""

import re
import shlex
import subprocess
import sys
from pathlib import Path

ID = (
    "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/"
    ".github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main"
)


def main() -> int:
    corpus, binary = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
    readme = Path(__file__).resolve().parent.parent / "README.md"
    demos = re.findall(r"<!-- demo: (\S+) -->\n```console\n(.*?)```", readme.read_text(encoding="utf-8"), re.S)
    if not demos:
        print("no demos found in README.md")
        return 1
    bad = 0
    for case, block in demos:
        first, _, want = block.partition("\n")
        cmd = shlex.split(first.removeprefix("$ ").replace('"$ID"', shlex.quote(ID)))
        if cmd[0] != "bundlecheck":
            print(f"{case}: the command must start with bundlecheck: {first}")
            bad += 1
            continue
        cwd = corpus / "test" / "assets" / "bundle-verify" / case
        proc = subprocess.run([str(binary)] + cmd[1:], cwd=cwd, capture_output=True, text=True)
        got = proc.stdout + proc.stderr + (f"(exit status {proc.returncode})\n" if proc.returncode else "")
        if got != want:
            print(f"{case}: README shows\n{want}\nbut bundlecheck printed\n{got}")
            bad += 1
        else:
            print(f"{case}: matches")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
