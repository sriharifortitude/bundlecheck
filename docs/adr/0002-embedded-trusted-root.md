# 2. Embed a snapshot of the trusted root; no TUF client

Status: accepted

## Context

Verifying against Sigstore's public-good instance needs its trusted root: Fulcio's certificates,
Rekor's and the CT logs' keys, and the timestamp authority's chain, each with the period it is
trusted for. Clients get it through TUF from `tuf-repo-cdn.sigstore.dev`, which keeps the root
current across key rotations and protects against a mirror serving an old one.

A TUF client is a substantial piece of security code in itself: metadata roles, threshold
signatures, expiry, rollback and freeze protection. Writing one from scratch for a diagnostic tool
would double the code that has to be right. Using go-tuf would add the dependency tree that
ADR 1 avoids.

## Decision

Embed the trusted roots for production and staging as they were distributed in
sigstore-python 4.5.1 (`sigstore/_store/`), and use them by default (`--staging` picks the
staging one). Accept `--trusted-root FILE` for anything else: a newer root, a private
deployment, or a test root.

| embedded file | SHA-256 |
| --- | --- |
| `internal/trustroot/roots/production.json` | `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66` |
| `internal/trustroot/roots/staging.json` | `81f5af777952d2c3955062ad56924c05ca916b5d49f3a0bce945faa475a8b1cc` |

## Consequences

The embedded root goes stale. A log, CA or timestamp authority added after the snapshot is
unknown to bundlecheck, and bundles that depend on it fail with "not in the trusted root" until
a newer root is given with `--trusted-root`. A key revoked by ending its validity period after
the snapshot is still trusted for times after that end. Both are reasons to pass a current root
(`cosign trusted-root create`, or the `trusted_root.json` a TUF client keeps) when it matters.

The roots are updated by hand in a release, from a TUF client's verified copy, with the hashes
above updated in the same commit.
