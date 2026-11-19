# 3. Verification policy: what has to hold, and where the specification left a choice

Status: accepted

## Context

The bundle and trusted root formats say what each field means. They leave some policy to the
client, and the conformance suite settles part of it. This records what bundlecheck requires,
and why, where a reader might expect otherwise.

## Decision

**Trusted time.** A certificate from Fulcio lives about ten minutes, so the signature is only as
good as the evidence of when it was made. That evidence is a log entry's integrated time,
trusted only when the log signed it (a signed entry timestamp), or an RFC 3161 timestamp from a
timestamp authority in the trusted root. At least one is required. *Every* trusted time must fall
inside the certificate's validity and the CA's validity period, not just one. A time that some
evidence vouches for and that is outside the certificate's validity is a contradiction, not
something the other evidence outweighs. An integrated time in the future is refused.

**Rekor v2.** Entries from a Rekor v2 log (`hashedrekord` and `dsse` 0.0.2) carry no time, so
those bundles need a timestamp. The log's own trusted period is checked at the timestamp's time:
at least one verified timestamp must fall inside it, or a retired log key could still vouch for
new entries. For DSSE, Rekor v2 logs the SHA-256 of the PAE, not of the
payload, and the entry is compared on that basis.

**Inclusion.** From bundle v0.2 on, each entry needs an inclusion proof, and the proof needs a
checkpoint signed by the log whose size and root are the proof's. The Merkle proof alone does not
pin the tree's size (`TestSizeIsNotBoundByTheProof`). A v0.1 bundle may instead rely on the signed
entry timestamp alone, because v0.1 predates both. Either way, something the log signed must
verify before an entry passes: a checkpoint or a signed entry timestamp. An inclusion proof
without either leads only to a root the bundle supplies itself, and proves nothing. (An automated
security review of the first commit found that a v0.1 bundle with such a proof, no signed entry
timestamp and a valid timestamp authority's timestamp verified. It no longer does; the tests in
`TestTimestamps` cover it.) The entry's body must record this bundle's
signature, key or certificate, and artifact digest. Otherwise the log vouches for some other
signature.

**Chain.** The bundle's certificates are the leaf and, optionally, intermediates. A
self-signed root in the bundle is refused outright: roots come only from the trusted root, and a
client that accepted one from the bundle would need to be sure it never used it as an anchor.
The leaf must have the code-signing extended key usage. A timestamp authority's certificate
must have time-stamping and is checked at the timestamp's own time, so a TSA chain that has since
expired still vouches for times when it was valid.

**Validity periods** in the trusted root include both ends. A period with no start is an error
in the root, and the whole root is refused rather than the one entry.

**Certificate transparency.** One verifying SCT from a CT log in the trusted root, issued while
that log was trusted, is enough. CT log keys must be ECDSA P-256 with SHA-256, the only kind
Sigstore's logs use.

**Identity.** The expected identity is compared for equality with the certificate's URI and
email SANs, and the issuer for equality with the Fulcio issuer extension (OID
1.3.6.1.4.1.57264.1.8, or the deprecated .1.1). There are no regular expressions. A pattern that
matched more than was meant would be a silent pass, and this tool answers one question about one
expected signer.

**Managed keys.** With `--key`, the bundle must have been signed with a key, and the log entry
must record that key. Certificate checks do not apply. A key bundle verified without `--key`, or a
certificate bundle with one, fails at the first step.

## Consequences

Each of these is enforced by a test that breaks it (`internal/verify/synthetic_test.go`), by a
conformance case, or both, and the mutation run in the README lists the ones that are not.
