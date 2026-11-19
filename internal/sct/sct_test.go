package sct

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"testing"
)

// Verification over real Fulcio certificates runs in the conformance cases (internal/cli), and
// over freshly made ones in internal/verify; these cover the TLS list parser on its own.

func one(sigLen int, ext []byte) []byte {
	var b bytes.Buffer
	b.WriteByte(0)
	b.Write(make([]byte, 32))
	binary.Write(&b, binary.BigEndian, uint64(1700000000000))
	binary.Write(&b, binary.BigEndian, uint16(len(ext)))
	b.Write(ext)
	b.Write([]byte{4, 3})
	binary.Write(&b, binary.BigEndian, uint16(sigLen))
	b.Write(make([]byte, sigLen))
	return b.Bytes()
}

func TestParse(t *testing.T) {
	s, err := parse(one(70, []byte{1, 2}))
	if err != nil {
		t.Fatal(err)
	}
	if s.Time.UnixMilli() != 1700000000000 || len(s.Signature) != 70 || len(s.Extensions) != 2 || s.HashAlg != 4 || s.SigAlg != 3 {
		t.Fatalf("%+v", s)
	}
	good := one(70, nil)
	for name, b := range map[string][]byte{
		"v2":       append([]byte{1}, good[1:]...),
		"trailing": append(append([]byte{}, good...), 0),
		"short":    good[:len(good)-1],
		"empty":    nil,
		"no id":    good[:20],
		"no time":  good[:36],
		"no exts":  good[:41],
		"no algs":  good[:43],
		"no sig":   good[:45],
	} {
		if _, err := parse(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(one(8, nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parse(b)
	})
}

func withList(list []byte) *x509.Certificate {
	v, _ := asn1.Marshal(list)
	return &x509.Certificate{Extensions: []pkix.Extension{{Id: oidSCTList, Value: v}}}
}

func TestEmbedded(t *testing.T) {
	a, b := one(70, nil), one(8, []byte{1})
	var list bytes.Buffer
	binary.Write(&list, binary.BigEndian, uint16(len(a)+len(b)+4))
	binary.Write(&list, binary.BigEndian, uint16(len(a)))
	list.Write(a)
	binary.Write(&list, binary.BigEndian, uint16(len(b)))
	list.Write(b)
	got, err := Embedded(withList(list.Bytes()))
	if err != nil || len(got) != 2 || len(got[1].Extensions) != 1 {
		t.Fatalf("%v %+v", err, got)
	}
	if got, err := Embedded(&x509.Certificate{}); err != nil || got != nil {
		t.Fatalf("no extension: %v %v", got, err)
	}
	full := list.Bytes()
	bad := append([]byte{}, full...)
	bad[1]++
	for name, l := range map[string][]byte{"total too long": bad, "cut short": full[:len(full)-1], "empty": nil} {
		if _, err := Embedded(withList(l)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := Embedded(&x509.Certificate{Extensions: []pkix.Extension{{Id: oidSCTList, Value: []byte{1, 2}}}}); err == nil {
		t.Error("an extension that is not an OCTET STRING parsed")
	}
}
