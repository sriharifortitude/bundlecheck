"""Mutation testing: apply each mutant below to the source, run the tests, and restore it.

    BUNDLECHECK_CONFORMANCE=PATH/TO/sigstore-conformance python3 scripts/mutate.py [NAME...]

Each mutant removes or inverts one check. A mutant the tests do not fail on is a check nothing
tests. Mutants that do not compile are reported separately, so they are not mistaken for kills.
With names, only those mutants run.
"""

import os
import pathlib
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parent.parent
if not os.environ.get("BUNDLECHECK_CONFORMANCE"):
    sys.exit("set BUNDLECHECK_CONFORMANCE: several mutants are only killed by the conformance cases")
env = os.environ
GO = "go"
V = "internal/verify/verify.go"
T = "internal/tsa/tsa.go"
S = "internal/sct/sct.go"
N = "internal/note/note.go"
K = "internal/merkle/merkle.go"
B = "internal/bundle/bundle.go"
R = "internal/trustroot/trustroot.go"
L = "internal/cli/cli.go"
M = [
    (V, "return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil", "return false", "root in the bundle's chain"),
    (V, 'if ms.MessageDigest.Algorithm != "SHA2_256" || !bytes.Equal(ms.MessageDigest.Digest, s.digest) {', 'if ms.MessageDigest.Algorithm != "SHA2_256" {', "message digest compared"),
    (V, "if !verifySig(s.key, art.Data, s.digest, ms.Signature) {", "if false {", "message signature"),
    (V, "if !verifySig(s.key, s.pae, sum[:], s.signature) {", "if false && !verifySig(s.key, s.pae, sum[:], s.signature) {", "DSSE signature"),
    (V, 'if strings.EqualFold(sub.Digest["sha256"], want) {', "if true {", "in-toto subject"),
    (V, 'if env.PayloadType != "application/vnd.in-toto+json" {', "if false {", "payload type"),
    (V, "if len(env.Signatures) != 1 {", "if len(env.Signatures) == 0 {", "one DSSE signature"),
    (V, "spec.Signature.Content != sig64 || !samePEM(spec.Signature.PublicKey.Content, s.leaf, s.key) {", "!samePEM(spec.Signature.PublicKey.Content, s.leaf, s.key) {", "hashedrekord signature"),
    (V, "!strings.EqualFold(spec.Data.Hash.Value, hex.EncodeToString(s.digest)) ||", "", "hashedrekord hash"),
    (V, "|| !samePEM(spec.Signature.PublicKey.Content, s.leaf, s.key) {", "{", "hashedrekord key"),
    (V, "!bytes.Equal(v.Data.Digest, want) || ", "(false && !bytes.Equal(v.Data.Digest, want)) || ", "hashedrekord v2 digest"),
    (V, "!bytes.Equal(v.Signature.Content, s.signature) || ", "", "hashedrekord v2 signature"),
    (V, " || !sameDER(verifier, s.leaf, s.key) {", " || (false && !sameDER(verifier, s.leaf, s.key)) {", "hashedrekord v2 verifier"),
    (V, "if s.pae != nil {", "if false {", "Rekor v2 DSSE logs the PAE hash"),
    (V, "spec.PayloadHash.Value != hex.EncodeToString(sum[:]) ||", "(false && spec.PayloadHash.Value != hex.EncodeToString(sum[:])) ||", "dsse payload hash"),
    (V, "spec.Signatures[0].Signature != sig64 || ", "", "dsse signature"),
    (V, "|| !samePEM(spec.Signatures[0].Verifier, s.leaf, s.key) {", "{", "dsse verifier"),
    (V, "spec.Content.Envelope.Payload != twice(env.Payload) || ", "", "intoto payload"),
    (V, "es.Sig != twice(s.signature) || ", "", "intoto signature"),
    (V, "spec.Content.PayloadHash.Value != hex.EncodeToString(sum[:]) ||", "(false && spec.Content.PayloadHash.Value != hex.EncodeToString(sum[:])) ||", "intoto payload hash"),
    (V, "|| !samePEM(es.PublicKey, s.leaf, s.key) {", "{", "intoto key"),
    (V, "if body.Kind != e.KindVersion.Kind || body.APIVersion != e.KindVersion.Version {", "if false {", "body kind and version"),
    (V, "if !log.Window.Contains(t) {", "if false {", "log window"),
    (V, "if t.After(s.pol.Now) {", "if false {", "future integrated time"),
    (V, "if err := verifySET(e, log); err != nil {", "if err := verifySET(e, log); false && err != nil {", "SET verified"),
    (V, 'return e.KindVersion.Version == "0.0.2" && e.KindVersion.Kind != "intoto"', "return false", "Rekor v2 detected"),
    (V, 'if s.b.Version() != "0.1" || e.InclusionPromise == nil {', "if false {", "inclusion proof required"),
    (V, 'err != nil {\n\t\ts.r.fail(name, "its inclusion proof fails', 'err != nil && false {\n\t\ts.r.fail(name, "its inclusion proof fails', "inclusion proof checked"),
    (V, 'if p.Checkpoint.Envelope == "" {\n\t\tif s.b.Version() == "0.1" {', 'if p.Checkpoint.Envelope == "" {\n\t\tif true {', "checkpoint required"),
    (V, "if err := cp.Verify(log.Key, log.KeyID); err != nil {", "if err := cp.Verify(log.Key, log.KeyID); false && err != nil {", "checkpoint signature"),
    (V, "if cp.Size != int64(p.TreeSize) || !bytes.Equal(cp.RootHash, p.RootHash) {", "if !bytes.Equal(cp.RootHash, p.RootHash) {", "checkpoint size"),
    (V, "if cp.Size != int64(p.TreeSize) || !bytes.Equal(cp.RootHash, p.RootHash) {", "if cp.Size != int64(p.TreeSize) {", "checkpoint root"),
    (V, "if !ts.Covers(s.signature) {", "if false {", "timestamp covers the signature"),
    (V, "if !auth.Window.Contains(ts.Time) {", "if false {", "TSA window"),
    (V, "if err := ts.CheckSignature(leaf); err != nil {", "if err := ts.CheckSignature(leaf); false && err != nil {", "TSA signature"),
    (V, "if len(auth.Chain) == 1 {\n\t\treturn nil\n\t}", "if true {\n\t\treturn nil\n\t}", "TSA chain verified"),
    (V, "CurrentTime: ts.Time, KeyUsages", "KeyUsages", "TSA chain at the timestamp's time"),
    (V, "[]x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}", "[]x509.ExtKeyUsage{x509.ExtKeyUsageAny}", "TSA EKU"),
    (V, "CurrentTime: t, KeyUsages", "KeyUsages", "leaf chain at the trusted time"),
    (V, "[]x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}", "[]x509.ExtKeyUsage{x509.ExtKeyUsageAny}", "code signing EKU"),
    (V, "if !auth.Window.Contains(t) {\n\t\t\tcontinue", "if false {\n\t\t\tcontinue", "CA window"),
    (V, "for _, t := range s.times {", "for _, t := range s.times[:1] {", "every trusted time"),
    (V, "if !log.Window.Contains(one.Time) {", "if false {", "CT log window"),
    (V, "if err := sct.Verify(one, s.leaf, issuer, key); err != nil {", "if err := sct.Verify(one, s.leaf, issuer, key); false && err != nil {", "SCT verified"),
    (V, "if bytes.Equal(s.leaf.RawIssuer, c.RawSubject) && s.leaf.CheckSignatureFrom(c) == nil {", "if bytes.Equal(s.leaf.RawIssuer, c.RawSubject) {", "SCT issuer must have signed the leaf"),
    (V, "if issuer == nil {\n\t\ts.r.fail(", "if false {\n\t\ts.r.fail(", "SCT issuer found"),
    (V, "if n == s.pol.Identity {", "if n == s.pol.Identity || true {", "identity compared"),
    (V, "case issuer != s.pol.Issuer:", "case false:", "issuer compared"),
    (V, "if s.pol.Key != nil {\n\t\tif vm.PublicKey == nil {", "if s.pol.Key != nil {\n\t\tif false {", "key given for a certificate bundle"),
    (V, 'if len(s.times) == 0 {\n\t\ts.r.fail("trusted time"', 'if false {\n\t\ts.r.fail("trusted time"', "a trusted time required"),
    (V, "if e.InclusionPromise == nil {", "if false {", "SET absent"),
    (V, "if !checkpointed {\n\t\t\t\ts.r.fail(name, \"nothing the log signed vouches for it: no signed entry", "if false {\n\t\t\t\ts.r.fail(name, \"nothing the log signed vouches for it: no signed entry", "SET-less entry needs a checkpoint"),
    (V, "if !checkpointed {\n\t\t\t\ts.r.fail(name, \"nothing the log signed vouches for it: Rekor v2", "if false {\n\t\t\t\ts.r.fail(name, \"nothing the log signed vouches for it: Rekor v2", "Rekor v2 entry needs a checkpoint"),
    (V, "if log.Window.Contains(s.tsaTimes[i]) {", "if true {", "Rekor v2 log window at the timestamp"),
    (V, "s.tsaTimes = append(s.tsaTimes, ts.Time.UTC())", "", "timestamp times recorded"),
    (T, "if resp.Status.Status != 0 && resp.Status.Status != 1 {", "if false {", "TSA status"),
    (T, "if !contentType.Equal(oidTSTInfo) {", "if false {", "signed attrs content type"),
    (T, "if !bytes.Equal(digest, sum(h, ts.tstBytes)) {", "if false {", "signed attrs message digest"),
    (T, "signed = append([]byte{0x31}, si.SignedAttrs.FullBytes[1:]...)", "signed = si.SignedAttrs.FullBytes", "signed attrs retagged"),
    (T, "if len(sd.SignerInfos) != 1 {", "if len(sd.SignerInfos) == 0 {", "one TSA signer"),
    (T, "if !sd.EncapContentInfo.EContentType.Equal(oidTSTInfo) {", "if false {", "TSTInfo content type"),
    (T, "return bytes.Equal(sum(ts.Hash, data), ts.Imprint)", "return true", "imprint compared"),
    (S, "if ext.ID.Equal(oidSCTList) {\n\t\t\t\tfound = true\n\t\t\t\tcontinue", "if ext.ID.Equal(oidSCTList) {\n\t\t\t\tfound = true", "SCT extension removed from TBS"),
    (S, "sha256.Sum256(issuer.RawSubjectPublicKeyInfo)", "sha256.Sum256(cert.RawSubjectPublicKeyInfo)", "issuer key hash"),
    (S, "_ = binary.Write(&b, binary.BigEndian, uint16(len(s.Extensions)))\n\tb.Write(s.Extensions)", "_ = binary.Write(&b, binary.BigEndian, uint16(0))", "SCT extensions signed"),
    (S, "if v[0] != 0 {", "if false {", "SCT version"),
    (S, "if err != nil || total != len(r.b) {", "if err != nil || (false && total != len(r.b)) {", "SCT list length"),
    (N, "if !bytes.Equal(s.Hint[:], keyID[:4]) {", "if false && !bytes.Equal(s.Hint[:], keyID[:4]) {", "key hint"),
    (N, '\ttext += "\\n"\n', "", "signed text ends in newline"),
    (N, 'if sigs == "" {', "if false {", "unsigned checkpoint"),
    (K, "if fn%2 == 1 || fn == sn {", "if fn%2 == 1 {", "right edge"),
    (K, "if sn != 0 {", "if false {", "short proof"),
    (B, "if (b.MessageSignature == nil) == (b.DSSEEnvelope == nil) {", "if b.MessageSignature == nil && b.DSSEEnvelope == nil {", "both contents"),
    (B, "if n != 1 {", "if n == 0 {", "two materials"),
    (R, "return !t.Before(w.Start) && (w.End == nil || !t.After(*w.End))", "return t.After(w.Start) && (w.End == nil || t.Before(*w.End))", "inclusive windows"),
    (R, 'if strings.HasPrefix(details, "PKCS1_") {', 'if false && strings.HasPrefix(details, "PKCS1_") {', "PKCS1 keys"),
    (L, 'case *keyPath != "" && (identity != "" || issuer != ""):', "case false:", "key and identity together"),
    (L, 'return &exitError{1, errors.New("not verified")}', 'return errors.New("not verified")', "exit 1 when not verified"),
    (L, "if _, err := os.Stat(arg); err != nil {", "if true {", "a file named like a digest is a file"),
]
only = sys.argv[1:]
surv = []
for f, a, b, name in M:
    if only and name not in only:
        continue
    p = root / f
    s = p.read_text(encoding="utf-8")
    if a not in s:
        print("NOT FOUND", name, flush=True)
        surv.append("notfound:" + name)
        continue
    p.write_text(s.replace(a, b, 1), encoding="utf-8", newline="\n")
    try:
        r = subprocess.run([GO, "test", "-count=1", "./..."], cwd=root, env=env, capture_output=True, text=True)
        if r.returncode == 0:
            print("SURVIVED", name, flush=True)
            surv.append(name)
        elif "build failed" in r.stdout + r.stderr or "[setup failed]" in r.stdout:
            print("NOBUILD", name, flush=True)
            surv.append("nobuild:" + name)
        else:
            print("killed  ", name, flush=True)
    finally:
        p.write_text(s, encoding="utf-8", newline="\n")
print(len(M), "mutants;", len(surv), "not killed:", surv)
sys.exit(1 if surv else 0)
