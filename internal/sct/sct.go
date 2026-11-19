// Package sct verifies the signed certificate timestamps a certificate carries: certificate
// transparency logs' promises that they logged the certificate (RFC 6962). Fulcio embeds them, so
// what a log signed is the precertificate: the certificate's TBS without the SCT extension.
package sct

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// SCT is one signed certificate timestamp.
type SCT struct {
	LogID      [32]byte
	Time       time.Time
	Extensions []byte
	HashAlg    byte
	SigAlg     byte
	Signature  []byte
	timestamp  uint64
}

type reader struct{ b []byte }

func (r *reader) take(n int) ([]byte, error) {
	if n > len(r.b) {
		return nil, errors.New("the SCT list ends early")
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, nil
}

func (r *reader) u16() (int, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return int(binary.BigEndian.Uint16(b)), nil
}

// Embedded returns the SCTs in a certificate's SCT list extension, or none.
func Embedded(cert *x509.Certificate) ([]SCT, error) {
	var raw []byte
	for _, e := range cert.Extensions {
		if e.Id.Equal(oidSCTList) {
			raw = e.Value
		}
	}
	if raw == nil {
		return nil, nil
	}
	// The extension's value is an OCTET STRING holding the TLS-encoded list.
	var list []byte
	if rest, err := asn1.Unmarshal(raw, &list); err != nil || len(rest) != 0 {
		return nil, errors.New("the SCT list extension is not an OCTET STRING")
	}
	r := &reader{list}
	total, err := r.u16()
	if err != nil || total != len(r.b) {
		return nil, errors.New("the SCT list's length does not match its contents")
	}
	var out []SCT
	for len(r.b) > 0 {
		n, err := r.u16()
		if err != nil {
			return nil, err
		}
		body, err := r.take(n)
		if err != nil {
			return nil, err
		}
		s, err := parse(body)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func parse(b []byte) (SCT, error) {
	r := &reader{b}
	var s SCT
	v, err := r.take(1)
	if err != nil {
		return s, err
	}
	if v[0] != 0 {
		return s, fmt.Errorf("SCT version %d is not v1", v[0])
	}
	id, err := r.take(32)
	if err != nil {
		return s, err
	}
	copy(s.LogID[:], id)
	ts, err := r.take(8)
	if err != nil {
		return s, err
	}
	s.timestamp = binary.BigEndian.Uint64(ts)
	s.Time = time.UnixMilli(int64(s.timestamp)).UTC()
	n, err := r.u16()
	if err != nil {
		return s, err
	}
	if s.Extensions, err = r.take(n); err != nil {
		return s, err
	}
	algs, err := r.take(2)
	if err != nil {
		return s, err
	}
	s.HashAlg, s.SigAlg = algs[0], algs[1]
	n, err = r.u16()
	if err != nil {
		return s, err
	}
	if s.Signature, err = r.take(n); err != nil {
		return s, err
	}
	if len(r.b) != 0 {
		return s, errors.New("an SCT has bytes after its signature")
	}
	return s, nil
}

// encode writes one DER TLV.
func encode(class, tag int, constructed bool, content []byte) []byte {
	first := byte(class<<6 | tag)
	if constructed {
		first |= 0x20
	}
	n := len(content)
	var length []byte
	switch {
	case n < 0x80:
		length = []byte{byte(n)}
	default:
		var digits []byte
		for v := n; v > 0; v >>= 8 {
			digits = append([]byte{byte(v)}, digits...)
		}
		length = append([]byte{0x80 | byte(len(digits))}, digits...)
	}
	out := append([]byte{first}, length...)
	return append(out, content...)
}

// precertTBS is the certificate's TBSCertificate with the SCT list extension removed.
func precertTBS(cert *x509.Certificate) ([]byte, error) {
	var tbs asn1.RawValue
	if rest, err := asn1.Unmarshal(cert.RawTBSCertificate, &tbs); err != nil || len(rest) != 0 {
		return nil, errors.New("the certificate's TBS does not parse")
	}
	var fields []asn1.RawValue
	for rest := tbs.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			return nil, errors.New("the certificate's TBS does not parse")
		}
		fields = append(fields, f)
	}
	var out []byte
	found := false
	for _, f := range fields {
		if f.Class != asn1.ClassContextSpecific || f.Tag != 3 {
			out = append(out, f.FullBytes...)
			continue
		}
		// [3] EXPLICIT Extensions, a SEQUENCE of Extension.
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(f.Bytes, &seq); err != nil {
			return nil, errors.New("the certificate's extensions do not parse")
		}
		var kept []byte
		for rest := seq.Bytes; len(rest) > 0; {
			var ext struct {
				ID       asn1.ObjectIdentifier
				Critical bool `asn1:"optional"`
				Value    []byte
			}
			var raw asn1.RawValue
			var err error
			if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
				return nil, errors.New("an extension does not parse")
			}
			if _, err := asn1.Unmarshal(raw.FullBytes, &ext); err != nil {
				return nil, errors.New("an extension does not parse")
			}
			if ext.ID.Equal(oidSCTList) {
				found = true
				continue
			}
			kept = append(kept, raw.FullBytes...)
		}
		out = append(out, encode(asn1.ClassContextSpecific, 3, true, encode(asn1.ClassUniversal, asn1.TagSequence, true, kept))...)
	}
	if !found {
		return nil, errors.New("the certificate has no SCT list extension")
	}
	return encode(asn1.ClassUniversal, asn1.TagSequence, true, out), nil
}

// signedData is what a log signs for a precertificate SCT (RFC 6962 section 3.2).
func signedData(s SCT, issuerKeyHash [32]byte, tbs []byte) []byte {
	var b bytes.Buffer
	b.WriteByte(0) // version v1
	b.WriteByte(0) // certificate_timestamp
	_ = binary.Write(&b, binary.BigEndian, s.timestamp)
	_ = binary.Write(&b, binary.BigEndian, uint16(1)) // precert_entry
	b.Write(issuerKeyHash[:])
	b.Write([]byte{byte(len(tbs) >> 16), byte(len(tbs) >> 8), byte(len(tbs))})
	b.Write(tbs)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(s.Extensions)))
	b.Write(s.Extensions)
	return b.Bytes()
}

// Verify checks one SCT on cert, which issuer issued, against a log key.
func Verify(s SCT, cert, issuer *x509.Certificate, key *ecdsa.PublicKey) error {
	if s.HashAlg != 4 || s.SigAlg != 3 {
		return fmt.Errorf("the SCT's algorithms (hash %d, signature %d) are not ECDSA with SHA-256", s.HashAlg, s.SigAlg)
	}
	tbs, err := precertTBS(cert)
	if err != nil {
		return err
	}
	issuerKeyHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	digest := sha256.Sum256(signedData(s, issuerKeyHash, tbs))
	if !ecdsa.VerifyASN1(key, digest[:], s.Signature) {
		return errors.New("the SCT's signature does not verify with the log's key")
	}
	return nil
}
