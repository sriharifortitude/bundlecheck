# bundlecheck

bundlecheck verifies a [Sigstore](https://www.sigstore.dev/) bundle and prints one line for every
check. When verification fails in CI, you see which check failed, what it found, and which
checks still passed.

It is written from the specifications on Go's standard library, with no Sigstore library, and
tested against the [sigstore-conformance](https://github.com/sigstore/sigstore-conformance)
suite, sigstore-python and cosign. It is a diagnostic tool. To gate a deploy or admit an image,
use cosign or sigstore-go, which are maintained by Sigstore's own people; bundlecheck is for
finding out why they said no.

<!-- demo: happy-path-v0.3 -->
```console
$ bundlecheck verify --bundle bundle.sigstore.json --identity "$ID" --issuer https://token.actions.githubusercontent.com ../a.txt
ok   signing certificate      issued to https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main by sigstore-intermediate, valid 2024-03-19T17:26:26Z to 2024-03-19T17:36:26Z
ok   signature                verifies over the artifact (SHA-256 a0cfc71271d6e278e57cd332ff957c3f7043fdda354c4cbb190a30d56efa01bf)
ok   log entry 1              hashedrekord 0.0.1 at index 79571823 in https://rekor.sigstore.dev, integrated at 2024-03-19T17:26:26Z (signed entry timestamp verifies)
ok   certificate chain        chains to a trusted certificate authority at every trusted time (1)
ok   certificate transparency https://ctfe.sigstore.dev/2022 logged the certificate at 2024-03-19T17:26:26Z
ok   identity                 https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main, as asserted by https://token.actions.githubusercontent.com
```

A bundle whose log entry was integrated after the signing certificate had expired:

<!-- demo: intoto-set-outside-signing-cert-validity_fail -->
```console
$ bundlecheck verify --bundle bundle.sigstore.json --identity "$ID" --issuer https://token.actions.githubusercontent.com --trusted-root trusted_root.json artifact
ok   signing certificate      issued to https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main by sigstore, valid 2023-02-01T00:00:00Z to 2023-02-01T00:10:00Z
ok   signature                the DSSE envelope's signature verifies (payload type application/vnd.in-toto+json)
ok   artifact                 the in-toto statement's subject "d.txt" is the artifact
ok   log entry 1              intoto 0.0.2 at index 5475922 in http://localhost:8000, integrated at 2023-02-02T00:00:00Z (signed entry timestamp verifies)
FAIL certificate chain        at 2023-02-02T00:00:00Z: sigstore: x509: certificate has expired or is not yet valid: current time 2023-02-02T00:00:00Z is after 2023-02-01T00:10:00Z
ok   certificate transparency http://localhost:8000 logged the certificate at 2023-02-01T00:00:00Z
ok   identity                 https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main, as asserted by https://token.actions.githubusercontent.com
bundlecheck: not verified
(exit status 1)
```

(`$ID` is the conformance suite's signing identity. Both bundles come from the suite, and CI
checks that this output is what the binary prints.)

## Install

```console
go install github.com/sriharifortitude/bundlecheck/cmd/bundlecheck@latest
```

## Usage

```
bundlecheck verify --bundle FILE (--identity ID --issuer URL | --key PEM)
                   [--trusted-root FILE] [--staging] [--json] ARTIFACT|sha256:HEX
```

- `--identity` and `--issuer` are the signer you expect: the certificate's SAN (a workflow URI or
  an email) and its OIDC issuer. Both are compared exactly; there are no patterns.
- `--key` verifies a bundle signed with a key rather than a Fulcio certificate.
- `--trusted-root` replaces the embedded production root (or, with `--staging`, the staging root).
  The embedded roots are a snapshot; see [ADR 2](docs/adr/0002-embedded-trusted-root.md).
- The artifact can be given as `sha256:` and its hex digest. For a DSSE bundle the artifact is
  the in-toto statement's subject.
- `--json` prints `{"verified": bool, "steps": [{"name", "ok", "detail"}]}`.

Exit status: 0 verified, 1 not verified, 2 a usage error or unreadable input.

`bundlecheck verify-bundle` takes the conformance suite's flag names
(`--certificate-identity`, `--certificate-oidc-issuer`), so the binary is its own conformance
entrypoint.

## What it checks

| step | passes when |
| --- | --- |
| signing certificate / signing key | the leaf parses, and the bundle's chain holds no root certificate; or a key was given for a key-signed bundle |
| signature | the message signature verifies over the artifact, or the DSSE signature over the envelope's PAE |
| artifact | the bundle's message digest, or an in-toto subject's SHA-256, is the artifact's |
| timestamp N | an RFC 3161 timestamp over the signature, signed by a timestamp authority in the trusted root whose chain was valid at the timestamp's time |
| log entry N | the log is in the trusted root; the entry records this signature, key and digest (hashedrekord 0.0.1 and 0.0.2, dsse 0.0.1, intoto 0.0.2); something the log signed verifies: a checkpoint whose root the inclusion proof leads to, or a signed entry timestamp (an inclusion proof alone proves nothing); and the entry falls in the log's trusted period, at its signed integrated time, which must not be in the future, or for Rekor v2, which records no time, at a verified timestamp's time |
| trusted time | at least one log time or timestamp is trusted |
| certificate chain | the leaf chains to a trusted Fulcio CA, for code signing, at *every* trusted time |
| certificate transparency | an SCT embedded in the leaf verifies with a CT log key from the trusted root |
| identity | the SAN and the issuer extension are the ones expected |

Why each rule is what it is: [ADR 3](docs/adr/0003-verification-policy.md).

## What is tested

- **The sigstore-conformance suite**, in CI through the suite's own GitHub Action, against
  production and staging. With signing skipped, that covers the 70 bundle-verify cases plus
  the CPython release bundles from cpython-release-tracker.
- **The reason for each rejection.** `internal/cli/conformance_test.go` runs every case and
  requires each of the 49 failing cases to fail at a named step, so a bundle rejected for the
  wrong reason fails the build.
- **sigstore-python 4.5.1**, run locally over the same 70 cases. It gets 66 right; the other 4 are
  those the suite's own workflow lists as sigstore-python's expected failures (two managed-key
  cases its CLI cannot express, a custom trust root for in-toto, and an inclusive TSA validity
  end). bundlecheck gets all 70 right.
- **cosign**, in CI over the same cases (`scripts/conformance.py`, with the known differences in
  `scripts/cosign-known.txt`).
- **A synthetic Sigstore**, `internal/verify/synthetic_test.go`, built from fresh keys in each
  test run. It has a CA with an intermediate, a CT log, a Rekor log, a timestamp authority
  (`internal/tsatest`, which writes RFC 3161 responses) and a Fulcio-style leaf with an embedded
  SCT. It produces every supported log entry kind. There are about 60 test cases. Most break one
  thing and check that the step responsible is the first to fail. Examples:
  - a future integrated time;
  - a log, CA or TSA outside its trusted period;
  - a checkpoint for another tree size or root;
  - each field of each entry kind pointing at another signature or key;
  - a missing SCT;
  - a server-auth-only leaf;
  - a TSA certificate without time-stamping;
  - a root in the bundle's chain.

  The encodings there are written from the specifications, not by calling the code under test.
- **Merkle proofs** against an independent recursive implementation of RFC 6962 section 2.1,
  for every leaf of every tree up to 70 leaves. Each proof is also checked with a flipped bit in
  each hash, with a hash missing or added, and against the wrong leaf or index.
- **Fuzzing** of the bundle, checkpoint, SCT list and timestamp parsers, and of the Merkle
  verifier, in CI.
- **Mutation testing**: `scripts/mutate.py` has 79 mutants across every package. Each removes or
  inverts one check: an entry field compared, a validity period, the time-stamping EKU, a CMS
  signed attribute, and so on. The tests kill all 79. The first run left 14 alive, which is where
  the test timestamp authority, the per-field entry tests and several others came from. It runs
  locally, not in CI, because a run takes about 20 minutes.

## What is not tested, and what it does not do

- No TUF client: the embedded trusted roots are a snapshot and go stale (ADR 2).
- Only RFC 3161 timestamps: no other kind of timestamp verification data.
- No signing, no online lookup of Rekor entries, and no policy beyond one identity and issuer:
  no regular expressions, no GitHub workflow claims (repository, ref, trigger) from the other
  Fulcio extensions.
- CT log keys must be ECDSA P-256 with SHA-256, which is what Sigstore's logs use.
- The verifier has not been reviewed by anyone who maintains a Sigstore client.

## License

MIT
