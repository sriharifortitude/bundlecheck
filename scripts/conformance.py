"""Run every sigstore-conformance bundle-verify case against a verifier, and say which come out wrong.

    python3 scripts/conformance.py CORPUS [--expect-wrong FILE] -- ENTRY...

CORPUS is a checkout of github.com/sigstore/sigstore-conformance. ENTRY is the command that takes
the conformance protocol's verify flags (--bundle, --certificate-identity,
--certificate-oidc-issuer, --key, --trusted-root, then the artifact):
`bin/bundlecheck verify-bundle`, or `cosign verify-blob`, whose flags have the same names.

A case comes out right when a directory named *_fail is rejected and any other is accepted.
--expect-wrong names a file listing cases known to come out wrong for this verifier, one per
line, with a reason after a '#'. The exit status is 1 if any case not listed comes out wrong, or
any listed case comes out right, so that the list cannot go stale.
"""

import argparse
import subprocess
import sys
from pathlib import Path

IDENTITY = (
    "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/"
    ".github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main"
)
ISSUER = "https://token.actions.githubusercontent.com"


def command(entry: list[str], case: Path, artifact: Path) -> list[str]:
    cmd = entry + ["--bundle", str(case / "bundle.sigstore.json")]
    if (case / "key.pub").exists():
        cmd += ["--key", str(case / "key.pub")]
    else:
        cmd += ["--certificate-identity", IDENTITY, "--certificate-oidc-issuer", ISSUER]
    if (case / "trusted_root.json").exists():
        cmd += ["--trusted-root", str(case / "trusted_root.json")]
    return cmd + [str(artifact)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus", type=Path)
    ap.add_argument("--expect-wrong", type=Path)
    ap.add_argument("entry", nargs="+")
    args = ap.parse_args()

    expected = set()
    if args.expect_wrong:
        for line in args.expect_wrong.read_text().splitlines():
            name = line.split("#", 1)[0].strip()
            if name:
                expected.add(name)

    root = args.corpus / "test" / "assets" / "bundle-verify"
    wrong, unexpected = [], []
    cases = sorted(p for p in root.iterdir() if p.is_dir())
    for case in cases:
        art = case / "artifact" if (case / "artifact").exists() else root / "a.txt"
        proc = subprocess.run(command(args.entry, case, art), capture_output=True, text=True)
        ok = (proc.returncode != 0) == case.name.endswith("_fail")
        if not ok:
            wrong.append(case.name)
        if ok == (case.name in expected):
            unexpected.append(case.name)
        lines = [l for l in proc.stdout.splitlines() if l.startswith("FAIL")]
        why = lines[0] if lines else ((proc.stderr.strip().splitlines() or [""])[-1])
        mark = "ok   " if ok else ("known" if case.name in expected else "WRONG")
        print(f"{mark} {case.name:60} exit {proc.returncode}  {why[:160]}")
    for name in sorted(expected - {c.name for c in cases}):
        unexpected.append(name + " (listed, but no such case)")
    print(f"{len(cases)} cases, {len(wrong)} wrong, {len(wrong) - len(set(wrong) & expected)} of them not listed")
    for name in unexpected:
        print("unexpected:", name)
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
