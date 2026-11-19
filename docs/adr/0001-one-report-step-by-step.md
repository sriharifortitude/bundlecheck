# 1. Verify step by step and report every step, with no Sigstore library

Status: accepted

## Context

A Sigstore bundle is accepted only when about eight separate checks hold. The signature has to be
over the artifact. The certificate has to chain to Fulcio, at a time something trusted vouches
for. A certificate transparency log has to have seen the certificate. The transparency log entry
has to be for exactly this signature, key and artifact, and the log has to prove it holds that
entry with a signed checkpoint. And the identity has to be the one expected. When verification
fails in CI, the question is which check failed and why.

The existing clients answer with one error, the first they meet, and a rejection is not
necessarily for the reason that matters. sigstore-python 4.5.1 rejects the conformance case
`intoto-set-outside-signing-cert-validity_fail` correctly, but it says "Integrated time only
supported for dsse/hashedrekord 0.0.1 types". It stops at a limit of its own before it reaches the
defect the case was built around, a log time after the certificate expired. bundlecheck reports
that defect: `FAIL certificate chain at 2023-02-02T00:00:00Z: ... current time
2023-02-02T00:00:00Z is after 2023-02-01T00:10:00Z`.

The obvious way to build a checker is to wrap sigstore-go. That would make bundlecheck as
correct as sigstore-go, and also only as informative, since its verifier stops at the first
failure.

## Decision

Implement each check here, on the standard library only: bundle parsing, the trusted root, RFC
6962 Merkle inclusion, C2SP signed-note checkpoints, RFC 3161 timestamps, embedded SCTs, the
four log entry kinds, the certificate chain and identity. Run every check that still makes sense
after a failure, and print one line for each, passed or failed, with what it found.

Keep the step names stable. They are the interface: `internal/cli/conformance_test.go` pins the
step each failing conformance case must fail at, so a rejection for the wrong reason fails the
build even though the suite would count it as a pass.

## Consequences

The verifier is security-critical code written from specifications, without a decade of a
library's fixes behind it. The checks against that risk are:

- the sigstore-conformance suite's 70 bundle-verify cases, each failing case pinned to its reason;
- a differential with sigstore-python over the same cases (see the README);
- tests that build a whole Sigstore world from fresh keys and break one thing at a time;
- mutation testing of every check.

These cover what they cover; they are not a substitute for review by people who maintain a Sigstore
client. The README says bundlecheck is a diagnostic tool, not a replacement for cosign or
sigstore-go in an admission controller or a deploy gate.

Signing, TUF, Rekor lookups and policy beyond one identity and issuer are out of scope.
