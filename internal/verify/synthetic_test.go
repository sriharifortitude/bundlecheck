package verify

// These tests build a whole Sigstore world from fresh keys: a certificate authority with an
// intermediate, a certificate transparency log, a transparency log, and a signer with a
// Fulcio-style certificate. Each test breaks one thing and checks that the step responsible
// fails, and that nothing else is blamed. The encodings (SCT signed data, signed entry timestamp,
// checkpoint, PAE, Merkle tree) are written out here from their specifications rather than by
// calling the code under test.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sriharifortitude/bundlecheck/internal/bundle"
	"github.com/sriharifortitude/bundlecheck/internal/trustroot"
	"github.com/sriharifortitude/bundlecheck/internal/tsatest"
)

const (
	testIdentity = "https://github.com/example/repo/.github/workflows/release.yml@refs/tags/v1"
	testIssuer   = "https://token.actions.githubusercontent.com"
)

var t0 = time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)

type fx struct {
	t                                         *testing.T
	rootKey, interKey, leafKey, logKey, ctKey *ecdsa.PrivateKey
	rootCert, interCert, leaf                 *x509.Certificate
	logID, ctID                               [32]byte
	artifact                                  []byte
	root                                      *trustroot.Root

	// What the bundle will say; tests change these before calling bundle().
	version     string
	integrated  time.Time
	noSET       bool
	noProof     bool
	sigOver     []byte // what the signer signs; the artifact unless a test says otherwise
	bodyEdit    func(map[string]any)
	treeSize    int // the checkpoint's size, normally the tree's
	dsse        bool
	subject     []byte // the in-toto subject's content, normally the artifact
	payloadType string
	intoto      bool // log the DSSE envelope as an intoto 0.0.2 entry rather than dsse 0.0.1
	rekorV2     bool // log a hashedrekord 0.0.2 entry, with no time, as Rekor v2 does
	entryEdit   func(*bundle.TlogEntry)
	cpRoot      []byte // the checkpoint's root hash, normally the tree's
	tsa         *tsatest.TSA
	timestamp   bool   // add an RFC 3161 timestamp from tsa
	tsOver      []byte // what the timestamp is over, normally the signature
	tsTime      time.Time
	eku         []x509.ExtKeyUsage
	extraChain  []*x509.Certificate
}

func key(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyID(k *ecdsa.PrivateKey) [32]byte {
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return sha256.Sum256(der)
}

func create(t *testing.T, tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func caTemplate(serial int64, cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"test"}},
		NotBefore:             t0.AddDate(-1, 0, 0),
		NotAfter:              t0.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
}

func newFx(t *testing.T) *fx {
	f := &fx{t: t, rootKey: key(t), interKey: key(t), leafKey: key(t), logKey: key(t), ctKey: key(t),
		artifact: []byte("the artifact\n"), version: bundle.MediaV03, integrated: t0}
	f.logID, f.ctID = keyID(f.logKey), keyID(f.ctKey)
	rt := caTemplate(1, "test root")
	f.rootCert = create(t, rt, rt, &f.rootKey.PublicKey, f.rootKey)
	f.interCert = create(t, caTemplate(2, "test intermediate"), f.rootCert, &f.interKey.PublicKey, f.rootKey)
	f.leaf = f.issue(t0.Add(-time.Minute), t0.Add(10*time.Minute), testIdentity, true)
	start := t0.AddDate(-1, 0, 0)
	tsa, err := tsatest.New(t0.AddDate(0, 0, -1), t0.AddDate(0, 0, 1), true)
	if err != nil {
		t.Fatal(err)
	}
	f.tsa, f.tsTime = tsa, t0.Add(30*time.Second)
	f.root = &trustroot.Root{
		Tlogs:                  []trustroot.Log{{BaseURL: "https://rekor.test", KeyID: f.logID[:], Key: &f.logKey.PublicKey, Window: trustroot.Window{Start: start}}},
		Ctlogs:                 []trustroot.Log{{BaseURL: "https://ct.test", KeyID: f.ctID[:], Key: &f.ctKey.PublicKey, Window: trustroot.Window{Start: start}}},
		CertificateAuthorities: []trustroot.Authority{{Name: "test CA", Chain: []*x509.Certificate{f.interCert, f.rootCert}, Window: trustroot.Window{Start: start}}},
		TimestampAuthorities:   []trustroot.Authority{{Name: "test TSA", Chain: []*x509.Certificate{tsa.Cert, tsa.Root}, Window: trustroot.Window{Start: start}}},
	}
	return f
}

func utf8DER(s string) []byte {
	b, _ := asn1.MarshalWithParams(s, "utf8")
	return b
}

// issue makes a Fulcio-style leaf: no subject, the identity as a URI SAN, the issuer in the
// 1.3.6.1.4.1.57264.1.8 extension, and (if withSCT) an embedded SCT from the test CT log.
func (f *fx) issue(notBefore, notAfter time.Time, identity string, withSCT bool) *x509.Certificate {
	u, _ := url.Parse(identity)
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(77),
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:            []*url.URL{u},
		ExtraExtensions: []pkix.Extension{{Id: oidIssuerV2, Value: utf8DER(testIssuer)}},
	}
	if f.eku != nil {
		tmpl.ExtKeyUsage = f.eku
	}
	if !withSCT {
		return create(f.t, tmpl, f.interCert, &f.leafKey.PublicKey, f.interKey)
	}
	// The precertificate's TBS is the final TBS without the SCT extension, which is appended
	// last, so issuing without it gives exactly those bytes.
	pre := create(f.t, tmpl, f.interCert, &f.leafKey.PublicKey, f.interKey)
	ms := uint64(notBefore.Add(time.Second).UnixMilli())
	var signed bytes.Buffer
	signed.Write([]byte{0, 0})
	binary.Write(&signed, binary.BigEndian, ms)
	binary.Write(&signed, binary.BigEndian, uint16(1))
	ikh := sha256.Sum256(f.interCert.RawSubjectPublicKeyInfo)
	signed.Write(ikh[:])
	tbs := pre.RawTBSCertificate
	signed.Write([]byte{byte(len(tbs) >> 16), byte(len(tbs) >> 8), byte(len(tbs))})
	signed.Write(tbs)
	signed.Write([]byte{0, 0})
	sum := sha256.Sum256(signed.Bytes())
	sig, err := ecdsa.SignASN1(rand.Reader, f.ctKey, sum[:])
	if err != nil {
		f.t.Fatal(err)
	}
	var sct bytes.Buffer
	sct.WriteByte(0)
	sct.Write(f.ctID[:])
	binary.Write(&sct, binary.BigEndian, ms)
	sct.Write([]byte{0, 0, 4, 3})
	binary.Write(&sct, binary.BigEndian, uint16(len(sig)))
	sct.Write(sig)
	var list bytes.Buffer
	binary.Write(&list, binary.BigEndian, uint16(sct.Len()+2))
	binary.Write(&list, binary.BigEndian, uint16(sct.Len()))
	list.Write(sct.Bytes())
	value, _ := asn1.Marshal(list.Bytes())
	tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: value})
	return create(f.t, tmpl, f.interCert, &f.leafKey.PublicKey, f.interKey)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func sign(t *testing.T, k *ecdsa.PrivateKey, data []byte) []byte {
	sum := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func pae(typ string, payload []byte) []byte {
	return []byte("DSSEv1 " + fmt.Sprint(len(typ)) + " " + typ + " " + fmt.Sprint(len(payload)) + " " + string(payload))
}

// Merkle tree, RFC 6962 section 2.1, recursively.
func leafHash(d []byte) []byte { h := sha256.Sum256(append([]byte{0}, d...)); return h[:] }
func node(l, r []byte) []byte  { h := sha256.Sum256(append(append([]byte{1}, l...), r...)); return h[:] }
func splitAt(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}
func mth(ls [][]byte) []byte {
	if len(ls) == 1 {
		return leafHash(ls[0])
	}
	k := splitAt(len(ls))
	return node(mth(ls[:k]), mth(ls[k:]))
}
func auditPath(m int, ls [][]byte) [][]byte {
	if len(ls) == 1 {
		return nil
	}
	k := splitAt(len(ls))
	if m < k {
		return append(auditPath(m, ls[:k]), mth(ls[k:]))
	}
	return append(auditPath(m-k, ls[k:]), mth(ls[:k]))
}

func (f *fx) bundle() *bundle.Bundle {
	t := f.t
	digest := sha256.Sum256(f.artifact)
	b := &bundle.Bundle{MediaType: f.version}
	vm := &b.VerificationMaterial
	vm.Certificate = &bundle.RawBytes{RawBytes: f.leaf.Raw}
	if len(f.extraChain) > 0 {
		vm.Certificate = nil
		vm.X509CertificateChain = &struct {
			Certificates []bundle.RawBytes `json:"certificates"`
		}{}
		for _, c := range append([]*x509.Certificate{f.leaf}, f.extraChain...) {
			vm.X509CertificateChain.Certificates = append(vm.X509CertificateChain.Certificates, bundle.RawBytes{RawBytes: c.Raw})
		}
	}

	var body map[string]any
	var signature []byte
	if f.dsse {
		subject := f.subject
		if subject == nil {
			subject = f.artifact
		}
		sd := sha256.Sum256(subject)
		payload, _ := json.Marshal(map[string]any{
			"_type":         "https://in-toto.io/Statement/v1",
			"subject":       []any{map[string]any{"name": "artifact", "digest": map[string]string{"sha256": hex.EncodeToString(sd[:])}}},
			"predicateType": "https://slsa.dev/provenance/v1",
			"predicate":     map[string]any{},
		})
		typ := "application/vnd.in-toto+json"
		if f.payloadType != "" {
			typ = f.payloadType
		}
		sig := sign(t, f.leafKey, pae(typ, payload))
		b.DSSEEnvelope = &bundle.DSSEEnvelope{Payload: payload, PayloadType: typ, Signatures: []bundle.DSSESignature{{Sig: sig}}}
		signature = sig
		ph := sha256.Sum256(payload)
		body = map[string]any{"apiVersion": "0.0.1", "kind": "dsse", "spec": map[string]any{
			"payloadHash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(ph[:])},
			"signatures":  []any{map[string]any{"signature": b64(sig), "verifier": b64(certPEM(f.leaf))}},
		}}
		if f.intoto {
			// intoto entries base64 the envelope's fields a second time.
			body = map[string]any{"apiVersion": "0.0.2", "kind": "intoto", "spec": map[string]any{"content": map[string]any{
				"envelope": map[string]any{"payloadType": typ, "payload": b64([]byte(b64(payload))),
					"signatures": []any{map[string]any{"sig": b64([]byte(b64(sig))), "publicKey": b64(certPEM(f.leaf))}}},
				"payloadHash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(ph[:])},
			}}}
		}
	} else {
		over := f.sigOver
		if over == nil {
			over = f.artifact
		}
		sig := sign(t, f.leafKey, over)
		b.MessageSignature = &bundle.MessageSignature{Signature: sig}
		b.MessageSignature.MessageDigest = &struct {
			Algorithm string `json:"algorithm"`
			Digest    []byte `json:"digest"`
		}{"SHA2_256", digest[:]}
		body = map[string]any{"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": map[string]any{
			"data":      map[string]any{"hash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(digest[:])}},
			"signature": map[string]any{"content": b64(sig), "publicKey": map[string]any{"content": b64(certPEM(f.leaf))}},
		}}
		signature = sig
		if f.rekorV2 {
			body = map[string]any{"apiVersion": "0.0.2", "kind": "hashedrekord", "spec": map[string]any{"hashedRekordV002": map[string]any{
				"data":      map[string]any{"algorithm": "SHA2_256", "digest": b64(digest[:])},
				"signature": map[string]any{"content": b64(sig), "verifier": map[string]any{"x509Certificate": map[string]any{"rawBytes": b64(f.leaf.Raw)}, "keyDetails": "PKIX_ECDSA_P256_SHA_256"}},
			}}}
		}
	}
	if f.bodyEdit != nil {
		f.bodyEdit(body)
	}
	raw, _ := json.Marshal(body)
	kind := body["kind"].(string)

	e := bundle.TlogEntry{LogIndex: 1002, KindVersion: bundle.KindVersion{Kind: kind, Version: body["apiVersion"].(string)}, IntegratedTime: bundle.Int64(f.integrated.Unix()), CanonicalizedBody: raw}
	e.LogID.KeyID = f.logID[:]
	if f.rekorV2 {
		e.IntegratedTime = 0
	}
	if !f.noSET && !f.rekorV2 {
		set := fmt.Sprintf(`{"body":"%s","integratedTime":%d,"logID":"%s","logIndex":%d}`, b64(raw), f.integrated.Unix(), hex.EncodeToString(f.logID[:]), 1002)
		e.InclusionPromise = &bundle.InclusionPromise{SignedEntryTimestamp: sign(t, f.logKey, []byte(set))}
	}
	if !f.noProof {
		ls := [][]byte{[]byte("a"), []byte("b"), raw, []byte("d"), []byte("e")}
		root := mth(ls)
		size := f.treeSize
		if size == 0 {
			size = len(ls)
		}
		cpRoot := root
		if f.cpRoot != nil {
			cpRoot = f.cpRoot
		}
		text := fmt.Sprintf("rekor.test - 1\n%d\n%s\n", size, b64(cpRoot))
		cp := text + "\n— rekor.test " + b64(append(append([]byte{}, f.logID[:4]...), sign(t, f.logKey, []byte(text))...)) + "\n"
		e.InclusionProof = &bundle.InclusionProof{LogIndex: 2, TreeSize: bundle.Int64(len(ls)), RootHash: root, Hashes: auditPath(2, ls), Checkpoint: bundle.Checkpoint{Envelope: cp}}
	}
	if f.entryEdit != nil {
		f.entryEdit(&e)
	}
	vm.TlogEntries = []bundle.TlogEntry{e}
	if f.timestamp {
		over := signature
		if f.tsOver != nil {
			over = f.tsOver
		}
		vm.TimestampVerificationData = &struct {
			RFC3161Timestamps []bundle.Timestamp `json:"rfc3161Timestamps"`
		}{[]bundle.Timestamp{{SignedTimestamp: f.tsa.Response(tsatest.Options{Time: f.tsTime, Over: over})}}}
	}
	return b
}

func (f *fx) run() *Report {
	return Verify(f.bundle(), f.root, Artifact{Data: f.artifact}, Policy{Identity: testIdentity, Issuer: testIssuer, Now: t0.Add(time.Hour)})
}

// failed returns the names of the failing steps.
func failed(r *Report) []string {
	var out []string
	for _, s := range r.Steps {
		if !s.OK {
			out = append(out, s.Name)
		}
	}
	return out
}

func expectOnly(t *testing.T, r *Report, step string) {
	t.Helper()
	got := failed(r)
	if r.OK() || len(got) == 0 || got[0] != step {
		t.Fatalf("want %q to fail first, failed %v\n%s", step, got, dump(r))
	}
}

func dump(r *Report) string {
	var b strings.Builder
	for _, s := range r.Steps {
		fmt.Fprintf(&b, "  %v %s: %s\n", s.OK, s.Name, s.Detail)
	}
	return b.String()
}

func TestHappyPath(t *testing.T) {
	for _, dsse := range []bool{false, true} {
		f := newFx(t)
		f.dsse = dsse
		r := f.run()
		if !r.OK() {
			t.Fatalf("dsse=%v:\n%s", dsse, dump(r))
		}
		want := []string{"signing certificate", "signature", "log entry 1", "certificate chain", "certificate transparency", "identity"}
		if dsse {
			want = []string{"signing certificate", "signature", "artifact", "log entry 1", "certificate chain", "certificate transparency", "identity"}
		}
		var names []string
		for _, s := range r.Steps {
			names = append(names, s.Name)
		}
		if strings.Join(names, ",") != strings.Join(want, ",") {
			t.Fatalf("steps %v, want %v", names, want)
		}
	}
}

func TestOneThingBroken(t *testing.T) {
	cases := []struct {
		name   string
		step   string
		break_ func(f *fx)
		pol    func(p *Policy)
	}{
		{"signature over other data", "signature", func(f *fx) { f.sigOver = []byte("other") }, nil},
		{"identity", "identity", nil, func(p *Policy) { p.Identity = "https://github.com/someone/else" }},
		{"issuer", "identity", nil, func(p *Policy) { p.Issuer = "https://accounts.google.com" }},
		{"in-toto subject", "artifact", func(f *fx) { f.dsse = true; f.subject = []byte("other") }, nil},
		{"integrated in the future", "log entry 1", nil, func(p *Policy) { p.Now = t0.Add(-time.Second) }},
		{"log not trusted yet", "log entry 1", func(f *fx) { f.root.Tlogs[0].Window.Start = t0.Add(time.Second) }, nil},
		{"log no longer trusted", "log entry 1", func(f *fx) { end := t0.Add(-time.Second); f.root.Tlogs[0].Window.End = &end }, nil},
		{"unknown log", "log entry 1", func(f *fx) { f.root.Tlogs[0].KeyID = []byte("other") }, nil},
		{"body for another artifact", "log entry 1", func(f *fx) {
			f.bodyEdit = func(m map[string]any) {
				m["spec"].(map[string]any)["data"].(map[string]any)["hash"].(map[string]any)["value"] = strings.Repeat("0", 64)
			}
		}, nil},
		{"body for another key", "log entry 1", func(f *fx) {
			other := f.issue(t0.Add(-time.Minute), t0.Add(10*time.Minute), testIdentity, false)
			f.bodyEdit = func(m map[string]any) {
				m["spec"].(map[string]any)["signature"].(map[string]any)["publicKey"] = map[string]any{"content": b64(certPEM(other))}
			}
		}, nil},
		{"body kind disagrees", "log entry 1", func(f *fx) { f.bodyEdit = func(m map[string]any) { m["apiVersion"] = "0.0.2" } }, nil},
		{"checkpoint for another size", "log entry 1", func(f *fx) { f.treeSize = 6 }, nil},
		{"no inclusion proof in v0.3", "log entry 1", func(f *fx) { f.noProof = true }, nil},
		{"no proof and no SET in v0.1", "log entry 1", func(f *fx) { f.version = bundle.MediaV01; f.noProof = true; f.noSET = true }, nil},
		{"no SET, so no time", "trusted time", func(f *fx) { f.noSET = true }, nil},
		{"integrated after the certificate expired", "certificate chain", func(f *fx) { f.integrated = t0.Add(11 * time.Minute) }, nil},
		{"integrated before the certificate", "certificate chain", func(f *fx) { f.integrated = t0.Add(-2 * time.Minute) }, nil},
		{"CA not trusted then", "certificate chain", func(f *fx) { f.root.CertificateAuthorities[0].Window.Start = t0.Add(time.Second) }, nil},
		{"CA is another one", "certificate chain", func(f *fx) {
			k := key(t)
			rt := caTemplate(9, "other root")
			f.root.CertificateAuthorities[0].Chain = []*x509.Certificate{create(t, rt, rt, &k.PublicKey, k)}
		}, nil},
		{"no SCT", "certificate transparency", func(f *fx) { f.leaf = f.issue(t0.Add(-time.Minute), t0.Add(10*time.Minute), testIdentity, false) }, nil},
		{"CT log unknown", "certificate transparency", func(f *fx) { f.root.Ctlogs = nil }, nil},
		{"CT log not trusted then", "certificate transparency", func(f *fx) { f.root.Ctlogs[0].Window.Start = t0 }, nil},
		{"CT log key differs", "certificate transparency", func(f *fx) { f.root.Ctlogs[0].Key = &key(t).PublicKey }, nil},
		{"root in the bundle's chain", "signing certificate", func(f *fx) { f.extraChain = []*x509.Certificate{f.interCert, f.rootCert} }, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			if c.break_ != nil {
				c.break_(f)
			}
			p := Policy{Identity: testIdentity, Issuer: testIssuer, Now: t0.Add(time.Hour)}
			if c.pol != nil {
				c.pol(&p)
			}
			r := Verify(f.bundle(), f.root, Artifact{Data: f.artifact}, p)
			expectOnly(t, r, c.step)
		})
	}
}

// A v0.1 bundle may rest on the signed entry timestamp alone, without an inclusion proof.
func TestV01WithSETOnly(t *testing.T) {
	f := newFx(t)
	f.version, f.noProof = bundle.MediaV01, true
	if r := f.run(); !r.OK() {
		t.Fatal(dump(r))
	}
}

// The window ends are inclusive: integrated exactly at the log's start, and at its end.
func TestWindowsInclusive(t *testing.T) {
	f := newFx(t)
	f.root.Tlogs[0].Window.Start = t0
	end := t0
	f.root.Tlogs[0].Window.End = &end
	if r := f.run(); !r.OK() {
		t.Fatal(dump(r))
	}
}

// An intermediate in the bundle's chain is fine; only a root is refused.
func TestIntermediateInBundle(t *testing.T) {
	f := newFx(t)
	f.extraChain = []*x509.Certificate{f.interCert}
	if r := f.run(); !r.OK() {
		t.Fatal(dump(r))
	}
}

func TestDigestOnly(t *testing.T) {
	f := newFx(t)
	sum := sha256.Sum256(f.artifact)
	r := Verify(f.bundle(), f.root, Artifact{Digest: sum[:]}, Policy{Identity: testIdentity, Issuer: testIssuer, Now: t0.Add(time.Hour)})
	if !r.OK() {
		t.Fatal(dump(r))
	}
	other := sha256.Sum256([]byte("other"))
	expectOnly(t, Verify(f.bundle(), f.root, Artifact{Digest: other[:]}, Policy{Identity: testIdentity, Issuer: testIssuer, Now: t0.Add(time.Hour)}), "artifact")
}

func TestKeyMaterial(t *testing.T) {
	f := newFx(t)
	b := f.bundle()
	// Signed with a certificate, but the caller gives a key.
	r := Verify(b, f.root, Artifact{Data: f.artifact}, Policy{Key: &f.leafKey.PublicKey, Now: t0.Add(time.Hour)})
	expectOnly(t, r, "signing key")

	// Signed with a key; no key given.
	b.VerificationMaterial.Certificate = nil
	b.VerificationMaterial.PublicKey = &struct {
		Hint string `json:"hint"`
	}{"k"}
	expectOnly(t, Verify(b, f.root, Artifact{Data: f.artifact}, Policy{Identity: testIdentity, Issuer: testIssuer}), "signing key")
}

// A managed-key bundle: the log entry names the key, and there is no certificate to chain.
func TestManagedKey(t *testing.T) {
	f := newFx(t)
	der, _ := x509.MarshalPKIXPublicKey(&f.leafKey.PublicKey)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	f.bodyEdit = func(m map[string]any) {
		m["spec"].(map[string]any)["signature"].(map[string]any)["publicKey"] = map[string]any{"content": b64(keyPEM)}
	}
	b := f.bundle()
	b.VerificationMaterial.Certificate = nil
	b.VerificationMaterial.PublicKey = &struct {
		Hint string `json:"hint"`
	}{"k"}
	r := Verify(b, f.root, Artifact{Data: f.artifact}, Policy{Key: &f.leafKey.PublicKey, Now: t0.Add(time.Hour)})
	if !r.OK() {
		t.Fatal(dump(r))
	}
	expectOnly(t, Verify(b, f.root, Artifact{Data: f.artifact}, Policy{Key: &key(t).PublicKey, Now: t0.Add(time.Hour)}), "signature")
}

func TestDSSEShape(t *testing.T) {
	f := newFx(t)
	f.dsse, f.payloadType = true, "text/plain"
	expectOnly(t, f.run(), "artifact")

	f = newFx(t)
	f.dsse = true
	b := f.bundle()
	b.DSSEEnvelope.Signatures = append(b.DSSEEnvelope.Signatures, b.DSSEEnvelope.Signatures[0])
	expectOnly(t, Verify(b, f.root, Artifact{Data: f.artifact}, Policy{Identity: testIdentity, Issuer: testIssuer, Now: t0.Add(time.Hour)}), "signature")
}

// From v0.2 on, an inclusion proof must come with the checkpoint that signs its root; v0.1
// bundles predate checkpoints.
func TestProofWithoutCheckpoint(t *testing.T) {
	for _, c := range []struct {
		version string
		ok      bool
	}{{bundle.MediaV03, false}, {bundle.MediaV02, false}, {bundle.MediaV01, true}} {
		f := newFx(t)
		f.version = c.version
		b := f.bundle()
		b.VerificationMaterial.TlogEntries[0].InclusionProof.Checkpoint.Envelope = ""
		r := Verify(b, f.root, Artifact{Data: f.artifact}, Policy{Identity: testIdentity, Issuer: testIssuer, Now: t0.Add(time.Hour)})
		if c.ok {
			if !r.OK() {
				t.Fatalf("%s: %s", c.version, dump(r))
			}
			continue
		}
		expectOnly(t, r, "log entry 1")
	}
}

// A certificate that is not for code signing does not sign artifacts, whoever issued it.
func TestCodeSigningRequired(t *testing.T) {
	f := newFx(t)
	f.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	f.leaf = f.issue(t0.Add(-time.Minute), t0.Add(10*time.Minute), testIdentity, true)
	expectOnly(t, f.run(), "certificate chain")
}

// Every trusted time must fall in the certificate's validity, not just the first.
func TestEveryTimeChecked(t *testing.T) {
	f := newFx(t)
	b := f.bundle()
	e := b.VerificationMaterial.TlogEntries[0]
	s := &state{b: b, root: f.root, pol: Policy{Identity: testIdentity, Issuer: testIssuer}, r: &Report{}, leaf: f.leaf}
	s.times = []time.Time{time.Unix(int64(e.IntegratedTime), 0), t0.Add(time.Hour)}
	s.certificate()
	if s.r.OK() {
		t.Fatal("a second time outside the certificate's validity passed")
	}
}

func otherCert(f *fx) *x509.Certificate {
	return f.issue(t0.Add(-time.Minute), t0.Add(10*time.Minute), testIdentity, false)
}

func spec(m map[string]any) map[string]any { return m["spec"].(map[string]any) }

func firstSig(m map[string]any) map[string]any {
	return spec(m)["content"].(map[string]any)["envelope"].(map[string]any)["signatures"].([]any)[0].(map[string]any)
}

func v2(m map[string]any) map[string]any { return spec(m)["hashedRekordV002"].(map[string]any) }

// Each field of each kind of log entry must match the bundle; an entry for another signature,
// key or payload is the log vouching for something else.
func TestEntryFields(t *testing.T) {
	cases := []struct {
		name string
		set  func(f *fx)
	}{
		{"hashedrekord signature", func(f *fx) {
			f.bodyEdit = func(m map[string]any) { spec(m)["signature"].(map[string]any)["content"] = b64([]byte("other")) }
		}},
		{"dsse signature", func(f *fx) {
			f.dsse = true
			f.bodyEdit = func(m map[string]any) {
				spec(m)["signatures"].([]any)[0].(map[string]any)["signature"] = b64([]byte("x"))
			}
		}},
		{"dsse verifier", func(f *fx) {
			f.dsse = true
			o := otherCert(f)
			f.bodyEdit = func(m map[string]any) {
				spec(m)["signatures"].([]any)[0].(map[string]any)["verifier"] = b64(certPEM(o))
			}
		}},
		{"dsse payload hash", func(f *fx) {
			f.dsse = true
			f.bodyEdit = func(m map[string]any) { spec(m)["payloadHash"].(map[string]any)["value"] = strings.Repeat("0", 64) }
		}},
		{"intoto payload", func(f *fx) {
			f.dsse, f.intoto = true, true
			f.bodyEdit = func(m map[string]any) {
				spec(m)["content"].(map[string]any)["envelope"].(map[string]any)["payload"] = b64([]byte(b64([]byte("{}"))))
			}
		}},
		{"intoto signature", func(f *fx) {
			f.dsse, f.intoto = true, true
			f.bodyEdit = func(m map[string]any) { firstSig(m)["sig"] = b64([]byte(b64([]byte("x")))) }
		}},
		{"intoto key", func(f *fx) {
			f.dsse, f.intoto = true, true
			o := otherCert(f)
			f.bodyEdit = func(m map[string]any) { firstSig(m)["publicKey"] = b64(certPEM(o)) }
		}},
		{"intoto payload hash", func(f *fx) {
			f.dsse, f.intoto = true, true
			f.bodyEdit = func(m map[string]any) {
				spec(m)["content"].(map[string]any)["payloadHash"].(map[string]any)["value"] = strings.Repeat("0", 64)
			}
		}},
		{"hashedrekord v2 digest", func(f *fx) {
			f.rekorV2, f.timestamp = true, true
			f.bodyEdit = func(m map[string]any) { v2(m)["data"].(map[string]any)["digest"] = b64(make([]byte, 32)) }
		}},
		{"hashedrekord v2 signature", func(f *fx) {
			f.rekorV2, f.timestamp = true, true
			f.bodyEdit = func(m map[string]any) { v2(m)["signature"].(map[string]any)["content"] = b64([]byte("x")) }
		}},
		{"hashedrekord v2 verifier", func(f *fx) {
			f.rekorV2, f.timestamp = true, true
			o := otherCert(f)
			f.bodyEdit = func(m map[string]any) {
				v2(m)["signature"].(map[string]any)["verifier"] = map[string]any{"x509Certificate": map[string]any{"rawBytes": b64(o.Raw)}}
			}
		}},
		{"entry kind disagrees with its body", func(f *fx) { f.entryEdit = func(e *bundle.TlogEntry) { e.KindVersion.Kind = "dsse" } }},
		{"entry version disagrees with its body", func(f *fx) { f.entryEdit = func(e *bundle.TlogEntry) { e.KindVersion.Version = "0.0.9" } }},
		{"checkpoint for another root", func(f *fx) { f.cpRoot = make([]byte, 32) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			c.set(f)
			expectOnly(t, f.run(), "log entry 1")
		})
	}
}

func TestEntryKindsHappy(t *testing.T) {
	for name, set := range map[string]func(f *fx){
		"intoto 0.0.2":                      func(f *fx) { f.dsse, f.intoto = true, true },
		"hashedrekord 0.0.2 with timestamp": func(f *fx) { f.rekorV2, f.timestamp = true, true },
		"SET and timestamp":                 func(f *fx) { f.timestamp = true },
		"timestamp only":                    func(f *fx) { f.timestamp, f.noSET = true, true },
	} {
		f := newFx(t)
		set(f)
		if r := f.run(); !r.OK() {
			t.Fatalf("%s:\n%s", name, dump(r))
		}
	}
}

func TestTimestamps(t *testing.T) {
	cases := []struct {
		name, step string
		set        func(f *fx)
	}{
		{"Rekor v2 without a timestamp", "log entry 1", func(f *fx) { f.rekorV2 = true }},
		{"Rekor v2 log not trusted at the timestamp's time", "log entry 1", func(f *fx) {
			f.rekorV2, f.timestamp = true, true
			end := f.tsTime.Add(-time.Second)
			f.root.Tlogs[0].Window.End = &end
		}},
		{"Rekor v2 without a checkpoint in a v0.1 bundle", "log entry 1", func(f *fx) {
			f.rekorV2, f.timestamp, f.version = true, true, bundle.MediaV01
			f.entryEdit = func(e *bundle.TlogEntry) { e.InclusionProof.Checkpoint.Envelope = "" }
		}},
		// A proof to a root the bundle supplies, with nothing the log signed, authenticates
		// nothing, even when a timestamp supplies a trusted time.
		{"v0.1 proof without checkpoint or SET", "log entry 1", func(f *fx) {
			f.version, f.noSET, f.timestamp = bundle.MediaV01, true, true
			f.entryEdit = func(e *bundle.TlogEntry) { e.InclusionProof.Checkpoint.Envelope = "" }
		}},
		{"over something else", "timestamp 1", func(f *fx) { f.timestamp, f.tsOver = true, []byte("other") }},
		{"TSA not trusted then", "timestamp 1", func(f *fx) {
			f.timestamp = true
			f.root.TimestampAuthorities[0].Window.Start = f.tsTime.Add(time.Second)
		}},
		{"TSA not in the root", "timestamp 1", func(f *fx) { f.timestamp = true; f.root.TimestampAuthorities = nil }},
		{"TSA certificate not for timestamping", "timestamp 1", func(f *fx) {
			a, err := tsatest.New(t0.AddDate(0, 0, -1), t0.AddDate(0, 0, 1), false)
			if err != nil {
				t.Fatal(err)
			}
			f.tsa, f.timestamp = a, true
			f.root.TimestampAuthorities[0].Chain = []*x509.Certificate{a.Cert, a.Root}
		}},
		{"TSA certificate expired at the time", "timestamp 1", func(f *fx) {
			a, err := tsatest.New(t0.AddDate(0, 0, -2), t0.Add(-time.Hour), true)
			if err != nil {
				t.Fatal(err)
			}
			f.tsa, f.timestamp = a, true
			f.root.TimestampAuthorities[0].Chain = []*x509.Certificate{a.Cert, a.Root}
		}},
		{"timestamp after the certificate expired", "certificate chain", func(f *fx) { f.timestamp, f.tsTime = true, t0.Add(time.Hour) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			c.set(f)
			expectOnly(t, f.run(), c.step)
		})
	}
}

// A CA with the intermediate's name but another key did not issue the certificate; the report
// says that, rather than blaming the SCTs.
func TestSCTIssuerByKeyNotName(t *testing.T) {
	f := newFx(t)
	k := key(t)
	impostor := caTemplate(2, "test intermediate")
	f.root.CertificateAuthorities[0].Chain = []*x509.Certificate{create(t, impostor, impostor, &k.PublicKey, k)}
	r := f.run()
	for _, s := range r.Steps {
		if s.Name == "certificate transparency" {
			if s.OK || !strings.Contains(s.Detail, "no certificate authority in the trusted root issued") {
				t.Fatalf("%+v", s)
			}
			return
		}
	}
	t.Fatalf("no certificate transparency step:\n%s", dump(r))
}
