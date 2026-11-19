// Package verify checks a Sigstore bundle step by step and says which step failed: that the
// signature is over the artifact, that the certificate chains to a trusted authority at a time a
// log or timestamp authority vouches for, that a certificate transparency log saw it, that the
// transparency log holds an entry for exactly this signature, and that the signer is who the
// caller expects.
package verify

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sriharifortitude/bundlecheck/internal/bundle"
	"github.com/sriharifortitude/bundlecheck/internal/merkle"
	"github.com/sriharifortitude/bundlecheck/internal/note"
	"github.com/sriharifortitude/bundlecheck/internal/sct"
	"github.com/sriharifortitude/bundlecheck/internal/trustroot"
	"github.com/sriharifortitude/bundlecheck/internal/tsa"
)

var (
	oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
)

// Policy is what the caller expects of the signer: an identity and issuer for a certificate,
// or a key the caller holds.
type Policy struct {
	Identity string
	Issuer   string
	Key      crypto.PublicKey
	// Now is the present, for "not in the future" checks; zero means the clock.
	Now time.Time
}

// Artifact is what was signed: its bytes, or only its SHA-256 digest.
type Artifact struct {
	Data   []byte
	Digest []byte
}

type Step struct {
	Name   string
	OK     bool
	Detail string
}

type Report struct {
	Steps []Step
}

// OK reports whether every step passed.
func (r *Report) OK() bool {
	for _, s := range r.Steps {
		if !s.OK {
			return false
		}
	}
	return len(r.Steps) > 0
}

func (r *Report) pass(name, format string, args ...any) {
	r.Steps = append(r.Steps, Step{name, true, fmt.Sprintf(format, args...)})
}

func (r *Report) fail(name, format string, args ...any) {
	r.Steps = append(r.Steps, Step{name, false, fmt.Sprintf(format, args...)})
}

type state struct {
	b      *bundle.Bundle
	root   *trustroot.Root
	pol    Policy
	r      *Report
	digest []byte
	leaf   *x509.Certificate
	key    crypto.PublicKey
	// signature is what timestamps and log entries are over: the message signature, or the
	// DSSE envelope's.
	signature []byte
	pae       []byte
	times     []time.Time
	// tsaTimes are the times verified timestamps vouch for, a subset of times. A Rekor v2
	// entry has no time of its own, so these are what its log's trusted period is checked at.
	tsaTimes []time.Time
}

// Verify runs every check and reports each one.
func Verify(b *bundle.Bundle, root *trustroot.Root, art Artifact, pol Policy) *Report {
	s := &state{b: b, root: root, pol: pol, r: &Report{}}
	if s.pol.Now.IsZero() {
		s.pol.Now = time.Now()
	}
	s.digest = art.Digest
	if art.Data != nil {
		sum := sha256.Sum256(art.Data)
		s.digest = sum[:]
	}
	if !s.material() {
		return s.r
	}
	s.content(art)
	s.timestamps()
	s.logEntries()
	if len(s.times) == 0 {
		s.r.fail("trusted time", "nothing in the bundle vouches for when it was signed: no signed log entry time and no timestamp verifies")
	}
	if s.leaf != nil {
		s.certificate()
		s.scts()
		s.identity()
	}
	return s.r
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// material works out the signing key: the caller's, or the bundle's certificate's.
func (s *state) material() bool {
	vm := s.b.VerificationMaterial
	if s.pol.Key != nil {
		if vm.PublicKey == nil {
			s.r.fail("signing key", "a key was given, but the bundle was signed with a certificate")
			return false
		}
		s.key = s.pol.Key
		s.r.pass("signing key", "the key given")
		return true
	}
	if vm.PublicKey != nil {
		s.r.fail("signing key", "the bundle was signed with a key (hint %q), and no key was given", vm.PublicKey.Hint)
		return false
	}
	certs := s.b.Certificates()
	leaf, err := x509.ParseCertificate(certs[0])
	if err != nil {
		s.r.fail("signing certificate", "it does not parse: %v", err)
		return false
	}
	for i, der := range certs[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			s.r.fail("signing certificate", "certificate %d in the bundle's chain does not parse: %v", i+2, err)
			return false
		}
		if selfSigned(c) {
			s.r.fail("signing certificate", "the bundle's chain includes a root certificate (%s); a root must come from the trusted root, never from the bundle", c.Subject)
			return false
		}
	}
	s.leaf, s.key = leaf, leaf.PublicKey
	s.r.pass("signing certificate", "issued to %s by %s, valid %s to %s", subjectName(leaf), leaf.Issuer.CommonName,
		leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	return true
}

func subjectName(c *x509.Certificate) string {
	for _, u := range c.URIs {
		return u.String()
	}
	for _, e := range c.EmailAddresses {
		return e
	}
	return c.Subject.String()
}

// verifySig checks a signature over data, whose SHA-256 is digest.
func verifySig(key crypto.PublicKey, data, digest, sig []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, digest, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) == nil
	case ed25519.PublicKey:
		return data != nil && ed25519.Verify(k, data, sig)
	}
	return false
}

// PAE is DSSE's pre-authentication encoding, what a DSSE signature is over.
func PAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

func (s *state) content(art Artifact) {
	if ms := s.b.MessageSignature; ms != nil {
		s.signature = ms.Signature
		if ms.MessageDigest != nil {
			if ms.MessageDigest.Algorithm != "SHA2_256" || !bytes.Equal(ms.MessageDigest.Digest, s.digest) {
				s.r.fail("artifact", "the bundle's message digest is not the artifact's SHA-256")
				return
			}
		}
		if s.digest == nil {
			s.r.fail("signature", "neither the artifact nor its digest was given")
			return
		}
		if !verifySig(s.key, art.Data, s.digest, ms.Signature) {
			s.r.fail("signature", "the signature does not verify over the artifact with the signing key")
			return
		}
		s.r.pass("signature", "verifies over the artifact (SHA-256 %s)", hex.EncodeToString(s.digest))
		return
	}
	env := s.b.DSSEEnvelope
	if len(env.Signatures) != 1 {
		s.r.fail("signature", "the DSSE envelope has %d signatures; exactly one is expected", len(env.Signatures))
		return
	}
	s.signature = env.Signatures[0].Sig
	s.pae = PAE(env.PayloadType, env.Payload)
	sum := sha256.Sum256(s.pae)
	if !verifySig(s.key, s.pae, sum[:], s.signature) {
		s.r.fail("signature", "the DSSE envelope's signature does not verify with the signing key")
		return
	}
	s.r.pass("signature", "the DSSE envelope's signature verifies (payload type %s)", env.PayloadType)
	if env.PayloadType != "application/vnd.in-toto+json" {
		s.r.fail("artifact", "payload type %s is not an in-toto statement, so nothing ties it to the artifact", env.PayloadType)
		return
	}
	var statement struct {
		Subject []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(env.Payload, &statement); err != nil {
		s.r.fail("artifact", "the in-toto statement does not parse: %v", err)
		return
	}
	want := hex.EncodeToString(s.digest)
	for _, sub := range statement.Subject {
		if strings.EqualFold(sub.Digest["sha256"], want) {
			s.r.pass("artifact", "the in-toto statement's subject %q is the artifact", sub.Name)
			return
		}
	}
	s.r.fail("artifact", "no subject of the in-toto statement has the artifact's SHA-256 %s", want)
}

// samePEM reports whether a base64-encoded PEM block holds this certificate or key.
func samePEM(b64 string, cert *x509.Certificate, key crypto.PublicKey) bool {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false
	}
	return sameDER(block.Bytes, cert, key)
}

func sameDER(der []byte, cert *x509.Certificate, key crypto.PublicKey) bool {
	if cert != nil {
		return bytes.Equal(der, cert.Raw)
	}
	want, err := x509.MarshalPKIXPublicKey(key)
	return err == nil && bytes.Equal(der, want)
}

// bodyMatches checks that a log entry records this bundle's signature, key and content.
func (s *state) bodyMatches(e bundle.TlogEntry) error {
	var body struct {
		APIVersion string          `json:"apiVersion"`
		Kind       string          `json:"kind"`
		Spec       json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(e.CanonicalizedBody, &body); err != nil {
		return fmt.Errorf("the entry's body does not parse: %v", err)
	}
	if body.Kind != e.KindVersion.Kind || body.APIVersion != e.KindVersion.Version {
		return fmt.Errorf("the entry says %s %s, its body %s %s", e.KindVersion.Kind, e.KindVersion.Version, body.Kind, body.APIVersion)
	}
	sig64 := base64.StdEncoding.EncodeToString(s.signature)
	mismatch := errors.New("the entry is for a different signature, key or artifact")
	switch body.Kind + " " + body.APIVersion {
	case "hashedrekord 0.0.1":
		var spec struct {
			Data struct {
				Hash struct{ Algorithm, Value string } `json:"hash"`
			} `json:"data"`
			Signature struct {
				Content   string `json:"content"`
				PublicKey struct {
					Content string `json:"content"`
				} `json:"publicKey"`
			} `json:"signature"`
		}
		if err := json.Unmarshal(body.Spec, &spec); err != nil {
			return fmt.Errorf("the entry's spec does not parse: %v", err)
		}
		if s.b.MessageSignature == nil || spec.Data.Hash.Algorithm != "sha256" || !strings.EqualFold(spec.Data.Hash.Value, hex.EncodeToString(s.digest)) ||
			spec.Signature.Content != sig64 || !samePEM(spec.Signature.PublicKey.Content, s.leaf, s.key) {
			return mismatch
		}
	case "hashedrekord 0.0.2":
		var spec struct {
			V struct {
				Data struct {
					Algorithm string `json:"algorithm"`
					Digest    []byte `json:"digest"`
				} `json:"data"`
				Signature struct {
					Content  []byte `json:"content"`
					Verifier struct {
						X509Certificate *bundle.RawBytes `json:"x509Certificate"`
						PublicKey       *bundle.RawBytes `json:"publicKey"`
					} `json:"verifier"`
				} `json:"signature"`
			} `json:"hashedRekordV002"`
		}
		if err := json.Unmarshal(body.Spec, &spec); err != nil {
			return fmt.Errorf("the entry's spec does not parse: %v", err)
		}
		// For a DSSE envelope, Rekor v2 logs the hash of what was signed: the PAE.
		want := s.digest
		if s.pae != nil {
			sum := sha256.Sum256(s.pae)
			want = sum[:]
		}
		v := spec.V
		var verifier []byte
		switch {
		case v.Signature.Verifier.X509Certificate != nil:
			verifier = v.Signature.Verifier.X509Certificate.RawBytes
		case v.Signature.Verifier.PublicKey != nil:
			verifier = v.Signature.Verifier.PublicKey.RawBytes
		}
		if v.Data.Algorithm != "SHA2_256" || !bytes.Equal(v.Data.Digest, want) || !bytes.Equal(v.Signature.Content, s.signature) || !sameDER(verifier, s.leaf, s.key) {
			return mismatch
		}
	case "dsse 0.0.1":
		var spec struct {
			PayloadHash struct{ Algorithm, Value string } `json:"payloadHash"`
			Signatures  []struct {
				Signature string `json:"signature"`
				Verifier  string `json:"verifier"`
			} `json:"signatures"`
		}
		if err := json.Unmarshal(body.Spec, &spec); err != nil {
			return fmt.Errorf("the entry's spec does not parse: %v", err)
		}
		if s.b.DSSEEnvelope == nil || len(spec.Signatures) != 1 {
			return mismatch
		}
		sum := sha256.Sum256(s.b.DSSEEnvelope.Payload)
		if spec.PayloadHash.Algorithm != "sha256" || spec.PayloadHash.Value != hex.EncodeToString(sum[:]) ||
			spec.Signatures[0].Signature != sig64 || !samePEM(spec.Signatures[0].Verifier, s.leaf, s.key) {
			return mismatch
		}
	case "intoto 0.0.2":
		var spec struct {
			Content struct {
				Envelope struct {
					Payload    string `json:"payload"`
					Signatures []struct {
						Sig       string `json:"sig"`
						PublicKey string `json:"publicKey"`
					} `json:"signatures"`
				} `json:"envelope"`
				PayloadHash struct{ Algorithm, Value string } `json:"payloadHash"`
			} `json:"content"`
		}
		if err := json.Unmarshal(body.Spec, &spec); err != nil {
			return fmt.Errorf("the entry's spec does not parse: %v", err)
		}
		env := s.b.DSSEEnvelope
		if env == nil || len(spec.Content.Envelope.Signatures) != 1 {
			return mismatch
		}
		// intoto entries base64 the envelope's already-base64 fields a second time.
		twice := func(b []byte) string {
			return base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(b)))
		}
		sum := sha256.Sum256(env.Payload)
		es := spec.Content.Envelope.Signatures[0]
		if spec.Content.PayloadHash.Algorithm != "sha256" || spec.Content.PayloadHash.Value != hex.EncodeToString(sum[:]) ||
			spec.Content.Envelope.Payload != twice(env.Payload) || es.Sig != twice(s.signature) || !samePEM(es.PublicKey, s.leaf, s.key) {
			return mismatch
		}
	default:
		return fmt.Errorf("log entries of kind %s %s are not supported", body.Kind, body.APIVersion)
	}
	return nil
}

// rekorV2 reports whether an entry comes from a Rekor v2 log, which records no time of its own.
func rekorV2(e bundle.TlogEntry) bool {
	return e.KindVersion.Version == "0.0.2" && e.KindVersion.Kind != "intoto"
}

func (s *state) logEntries() {
	entries := s.b.VerificationMaterial.TlogEntries
	if len(entries) == 0 {
		s.r.fail("transparency log", "the bundle has no log entry")
		return
	}
	for i, e := range entries {
		name := fmt.Sprintf("log entry %d", i+1)
		log := trustroot.FindLog(s.root.Tlogs, e.LogID.KeyID)
		if log == nil {
			s.r.fail(name, "its log (key ID %s) is not in the trusted root", base64.StdEncoding.EncodeToString(e.LogID.KeyID))
			continue
		}
		if err := s.bodyMatches(e); err != nil {
			s.r.fail(name, "%v", err)
			continue
		}
		checkpointed, ok := s.inclusion(name, e, log)
		if !ok {
			continue
		}
		if rekorV2(e) {
			if !checkpointed {
				s.r.fail(name, "nothing the log signed vouches for it: Rekor v2 entries need a signed checkpoint")
				continue
			}
			// The entry has no time, so the log must have been trusted when a verified
			// timestamp says the signature existed; a retired log key vouches for nothing new.
			var during *time.Time
			for i := range s.tsaTimes {
				if log.Window.Contains(s.tsaTimes[i]) {
					during = &s.tsaTimes[i]
					break
				}
			}
			if during == nil {
				s.r.fail(name, "%s %s from %s, which records no time, and no verified timestamp falls in the period the trusted root trusts that log for", e.KindVersion.Kind, e.KindVersion.Version, log.BaseURL)
				continue
			}
			s.r.pass(name, "%s %s at index %d in %s, included (signed checkpoint); trusted at the timestamp's %s", e.KindVersion.Kind, e.KindVersion.Version, e.LogIndex, log.BaseURL, during.Format(time.RFC3339))
			continue
		}
		t := time.Unix(int64(e.IntegratedTime), 0).UTC()
		if !log.Window.Contains(t) {
			s.r.fail(name, "integrated at %s, outside the period the trusted root trusts %s for", t.Format(time.RFC3339), log.BaseURL)
			continue
		}
		if t.After(s.pol.Now) {
			s.r.fail(name, "integrated at %s, which is in the future", t.Format(time.RFC3339))
			continue
		}
		if e.InclusionPromise == nil {
			// Without a signed entry timestamp, only a signed checkpoint shows the log holds
			// the entry; a proof to a root the bundle itself supplies shows nothing.
			if !checkpointed {
				s.r.fail(name, "nothing the log signed vouches for it: no signed entry timestamp and no signed checkpoint")
				continue
			}
			s.r.pass(name, "%s %s at index %d in %s, included (signed checkpoint); without a signed entry timestamp its time is not trusted", e.KindVersion.Kind, e.KindVersion.Version, e.LogIndex, log.BaseURL)
			continue
		}
		if err := verifySET(e, log); err != nil {
			s.r.fail(name, "%v", err)
			continue
		}
		s.times = append(s.times, t)
		s.r.pass(name, "%s %s at index %d in %s, integrated at %s (signed entry timestamp verifies)", e.KindVersion.Kind, e.KindVersion.Version, e.LogIndex, log.BaseURL, t.Format(time.RFC3339))
	}
}

// inclusion checks an entry's inclusion proof and the checkpoint it leads to, and reports
// whether a checkpoint the log signed verified. Bundles from v0.2 on must have both; a v0.1
// bundle may rely on the signed entry timestamp alone, which logEntries then requires.
func (s *state) inclusion(name string, e bundle.TlogEntry, log *trustroot.Log) (checkpointed, ok bool) {
	p := e.InclusionProof
	if p == nil {
		if s.b.Version() != "0.1" || e.InclusionPromise == nil {
			s.r.fail(name, "it has no inclusion proof, so nothing shows the log holds it")
			return false, false
		}
		return false, true
	}
	if err := merkle.Verify(int64(p.LogIndex), int64(p.TreeSize), merkle.LeafHash(e.CanonicalizedBody), p.RootHash, p.Hashes); err != nil {
		s.r.fail(name, "its inclusion proof fails: %v", err)
		return false, false
	}
	if p.Checkpoint.Envelope == "" {
		if s.b.Version() == "0.1" {
			return false, true
		}
		s.r.fail(name, "its inclusion proof has no checkpoint, so nothing signed says the log has that root")
		return false, false
	}
	cp, err := note.Parse(p.Checkpoint.Envelope)
	if err != nil {
		s.r.fail(name, "its checkpoint: %v", err)
		return false, false
	}
	if err := cp.Verify(log.Key, log.KeyID); err != nil {
		s.r.fail(name, "its checkpoint: %v", err)
		return false, false
	}
	if cp.Size != int64(p.TreeSize) || !bytes.Equal(cp.RootHash, p.RootHash) {
		s.r.fail(name, "its checkpoint is for a tree of %d with another root, not the proof's tree of %d", cp.Size, p.TreeSize)
		return false, false
	}
	return true, true
}

// verifySET checks a signed entry timestamp: the log's signature over the entry's body, time,
// log ID and index, as canonical JSON.
func verifySET(e bundle.TlogEntry, log *trustroot.Log) error {
	payload := fmt.Sprintf(`{"body":%q,"integratedTime":%d,"logID":%q,"logIndex":%d}`,
		base64.StdEncoding.EncodeToString(e.CanonicalizedBody), e.IntegratedTime, hex.EncodeToString(e.LogID.KeyID), e.LogIndex)
	sum := sha256.Sum256([]byte(payload))
	if !verifySig(log.Key, []byte(payload), sum[:], e.InclusionPromise.SignedEntryTimestamp) {
		return errors.New("its signed entry timestamp does not verify with the log's key")
	}
	return nil
}

func (s *state) timestamps() {
	tvd := s.b.VerificationMaterial.TimestampVerificationData
	if tvd == nil {
		return
	}
	for i, raw := range tvd.RFC3161Timestamps {
		name := fmt.Sprintf("timestamp %d", i+1)
		ts, err := tsa.ParseResponse(raw.SignedTimestamp)
		if err != nil {
			s.r.fail(name, "%v", err)
			continue
		}
		if !ts.Covers(s.signature) {
			s.r.fail(name, "it is over something other than the bundle's signature")
			continue
		}
		var problems []string
		ok := false
		for _, auth := range s.root.TimestampAuthorities {
			if err := checkTimestampAuthority(ts, auth); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", auth.Name, err))
				continue
			}
			s.times = append(s.times, ts.Time.UTC())
			s.tsaTimes = append(s.tsaTimes, ts.Time.UTC())
			s.r.pass(name, "%s vouches for %s", auth.Name, ts.Time.UTC().Format(time.RFC3339))
			ok = true
			break
		}
		if !ok {
			if len(problems) == 0 {
				problems = []string{"the trusted root has no timestamp authorities"}
			}
			s.r.fail(name, "no trusted timestamp authority signed it (%s)", strings.Join(problems, "; "))
		}
	}
}

func checkTimestampAuthority(ts *tsa.Timestamp, auth trustroot.Authority) error {
	if !auth.Window.Contains(ts.Time) {
		return fmt.Errorf("the timestamp's time %s is outside the period it is trusted for", ts.Time.UTC().Format(time.RFC3339))
	}
	leaf := auth.Chain[0]
	if err := ts.CheckSignature(leaf); err != nil {
		return err
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(auth.Chain[len(auth.Chain)-1])
	for _, c := range auth.Chain[1 : len(auth.Chain)-1] {
		inter.AddCert(c)
	}
	if len(auth.Chain) == 1 {
		return nil
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: ts.Time, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}})
	if err != nil {
		return fmt.Errorf("its certificate was not valid at the timestamp's time: %v", err)
	}
	return nil
}

// certificate checks that the signing certificate chains to a trusted certificate authority at
// every trusted time: each must fall inside the certificate's short validity.
func (s *state) certificate() {
	if len(s.times) == 0 {
		return
	}
	for _, t := range s.times {
		if _, err := s.chainAt(t); err != nil {
			s.r.fail("certificate chain", "at %s: %v", t.Format(time.RFC3339), err)
			return
		}
	}
	s.r.pass("certificate chain", "chains to a trusted certificate authority at every trusted time (%d)", len(s.times))
}

func (s *state) chainAt(t time.Time) ([]*x509.Certificate, error) {
	var problems []string
	for _, auth := range s.root.CertificateAuthorities {
		if !auth.Window.Contains(t) {
			continue
		}
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(auth.Chain[len(auth.Chain)-1])
		for _, c := range auth.Chain[:len(auth.Chain)-1] {
			inter.AddCert(c)
		}
		chains, err := s.leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: t, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
		if err == nil {
			return chains[0], nil
		}
		problems = append(problems, fmt.Sprintf("%s: %v", auth.Name, err))
	}
	if len(problems) == 0 {
		return nil, errors.New("no certificate authority in the trusted root is trusted at that time")
	}
	return nil, errors.New(strings.Join(problems, "; "))
}

// issuer finds the trusted-root certificate that signed the leaf. The SCTs are over the issuer's
// key hash, so they can be checked whether or not the chain verifies at a trusted time, and the
// report says so either way.
func (s *state) issuer() *x509.Certificate {
	for _, auth := range s.root.CertificateAuthorities {
		for _, c := range auth.Chain {
			if bytes.Equal(s.leaf.RawIssuer, c.RawSubject) && s.leaf.CheckSignatureFrom(c) == nil {
				return c
			}
		}
	}
	return nil
}

func (s *state) scts() {
	issuer := s.issuer()
	if issuer == nil {
		s.r.fail("certificate transparency", "no certificate authority in the trusted root issued the certificate, so its SCTs cannot be checked")
		return
	}
	list, err := sct.Embedded(s.leaf)
	if err != nil {
		s.r.fail("certificate transparency", "%v", err)
		return
	}
	if len(list) == 0 {
		s.r.fail("certificate transparency", "the certificate carries no signed certificate timestamp")
		return
	}
	var problems []string
	for _, one := range list {
		log := trustroot.FindLog(s.root.Ctlogs, one.LogID[:])
		if log == nil {
			problems = append(problems, "an SCT from a log not in the trusted root")
			continue
		}
		key, ok := log.Key.(*ecdsa.PublicKey)
		if !ok {
			problems = append(problems, log.BaseURL+": not an ECDSA key")
			continue
		}
		if !log.Window.Contains(one.Time) {
			problems = append(problems, log.BaseURL+": the SCT is outside the period the log is trusted for")
			continue
		}
		if err := sct.Verify(one, s.leaf, issuer, key); err != nil {
			problems = append(problems, log.BaseURL+": "+err.Error())
			continue
		}
		s.r.pass("certificate transparency", "%s logged the certificate at %s", log.BaseURL, one.Time.Format(time.RFC3339))
		return
	}
	s.r.fail("certificate transparency", "no SCT verifies: %s", strings.Join(problems, "; "))
}

func issuerOf(c *x509.Certificate) string {
	for _, e := range c.Extensions {
		switch {
		case e.Id.Equal(oidIssuerV2):
			var v string
			if _, err := asn1.UnmarshalWithParams(e.Value, &v, "utf8"); err == nil {
				return v
			}
		case e.Id.Equal(oidIssuerV1):
			return string(e.Value)
		}
	}
	return ""
}

func (s *state) identity() {
	var names []string
	for _, u := range s.leaf.URIs {
		names = append(names, u.String())
	}
	names = append(names, s.leaf.EmailAddresses...)
	matched := false
	for _, n := range names {
		if n == s.pol.Identity {
			matched = true
		}
	}
	issuer := issuerOf(s.leaf)
	switch {
	case !matched:
		s.r.fail("identity", "the certificate is for %s, not %s", strings.Join(names, ", "), s.pol.Identity)
	case issuer != s.pol.Issuer:
		s.r.fail("identity", "%s, but issued by %q, not %q", s.pol.Identity, issuer, s.pol.Issuer)
	default:
		s.r.pass("identity", "%s, as asserted by %s", s.pol.Identity, issuer)
	}
}
