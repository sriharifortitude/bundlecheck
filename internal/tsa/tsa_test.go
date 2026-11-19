package tsa

import (
	"encoding/asn1"
	"testing"
	"time"

	"github.com/sriharifortitude/bundlecheck/internal/tsatest"
)

// Real timestamps are exercised end to end by the conformance cases (internal/cli); these cover
// what those cannot: responses that are refused or malformed.

func TestRefusedResponse(t *testing.T) {
	for status := 2; status <= 5; status++ {
		der, _ := asn1.Marshal(struct{ Status struct{ Status int } }{struct{ Status int }{status}})
		if _, err := ParseResponse(der); err == nil {
			t.Errorf("status %d parsed", status)
		}
	}
	der, _ := asn1.Marshal(struct{ Status struct{ Status int } }{})
	if _, err := ParseResponse(der); err == nil {
		t.Error("a granted response with no token parsed")
	}
}

func TestMalformed(t *testing.T) {
	notSignedData, _ := asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}{asn1.ObjectIdentifier{1, 2, 3}, asn1.RawValue{FullBytes: []byte{5, 0}}})
	for name, der := range map[string][]byte{
		"empty":           nil,
		"trailing":        append(append([]byte{}, notSignedData...), 0),
		"not signed data": notSignedData,
		"not a sequence":  {4, 1, 0},
		"truncated":       notSignedData[:len(notSignedData)-1],
	} {
		if _, err := Parse(der); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func FuzzParseResponse(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x30, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		ts, err := ParseResponse(der)
		if err != nil {
			return
		}
		_ = ts.Covers(der)
	})
}

func TestTestAuthority(t *testing.T) {
	now := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	a, err := tsatest.New(now.Add(-time.Hour), now.Add(time.Hour), true)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := ParseResponse(a.Response(tsatest.Options{Time: now, Over: []byte("sig")}))
	if err != nil {
		t.Fatal(err)
	}
	if !ts.Time.Equal(now) || !ts.Covers([]byte("sig")) || ts.Covers([]byte("other")) || len(ts.Certificates) != 1 {
		t.Fatalf("%+v", ts)
	}
	if err := ts.CheckSignature(a.Cert); err != nil {
		t.Fatal(err)
	}
	if ts.CheckSignature(a.Root) == nil {
		t.Fatal("verified with the root's key")
	}

	for name, o := range map[string]tsatest.Options{
		"attribute content type": {AttrContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}},
		"attribute digest":       {WrongDigest: true},
	} {
		o.Time, o.Over = now, []byte("sig")
		ts, err := ParseResponse(a.Response(o))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if ts.CheckSignature(a.Cert) == nil {
			t.Errorf("%s: verified", name)
		}
	}
	for name, o := range map[string]tsatest.Options{
		"refused":          {Status: 2},
		"waiting":          {Status: 3},
		"two signers":      {TwoSigners: true},
		"not over TSTInfo": {EContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}},
	} {
		o.Time, o.Over = now, []byte("sig")
		if _, err := ParseResponse(a.Response(o)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// Status 1 is "granted with modifications".
	if _, err := ParseResponse(a.Response(tsatest.Options{Time: now, Over: []byte("sig"), Status: 1})); err != nil {
		t.Errorf("granted with modifications: %v", err)
	}
}
