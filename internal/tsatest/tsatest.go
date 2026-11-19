// Package tsatest is a timestamp authority for tests: it issues RFC 3161 responses, encoded here
// from the RFC and RFC 5652 rather than by the parser under test, and can be told to get one
// detail wrong.
package tsatest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"
)

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	OIDTSTInfo       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidECDSASHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

// TSA is a root and a timestamping certificate under it.
type TSA struct {
	Key        *ecdsa.PrivateKey
	Cert, Root *x509.Certificate
}

// New makes a TSA whose certificate is valid from notBefore to notAfter. Without timestamping,
// the certificate lacks the time-stamping extended key usage.
func New(notBefore, notAfter time.Time, timestamping bool) (*TSA, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test TSA root"},
		NotBefore: notBefore.AddDate(-1, 0, 0), NotAfter: notAfter.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, rt, rt, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	root, _ := x509.ParseCertificate(der)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test TSA"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	if timestamping {
		lt.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}
	} else {
		lt.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}
	der, err = x509.CreateCertificate(rand.Reader, lt, root, &key.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	return &TSA{Key: key, Cert: cert, Root: root}, nil
}

// Options says what to timestamp, and what to get wrong.
type Options struct {
	Time time.Time
	Over []byte
	// Status is the response's PKIStatus; 0 is granted.
	Status int
	// AttrContentType, when set, replaces the content-type signed attribute's value.
	AttrContentType asn1.ObjectIdentifier
	// EContentType, when set, replaces the encapsulated content's type.
	EContentType asn1.ObjectIdentifier
	// WrongDigest makes the message-digest signed attribute the hash of something else.
	WrongDigest bool
	// TwoSigners repeats the signer info.
	TwoSigners bool
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func wrap(class, tag int, inner []byte) []byte {
	return must(asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: inner}))
}

func set(inner []byte) []byte { return wrap(asn1.ClassUniversal, asn1.TagSet, inner) }

type algorithm struct{ Algorithm asn1.ObjectIdentifier }

func attribute(oid asn1.ObjectIdentifier, value []byte) []byte {
	return must(asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue
	}{oid, asn1.RawValue{FullBytes: set(value)}}))
}

// Response issues a DER TimeStampResp.
func (a *TSA) Response(o Options) []byte {
	imprint := sha256.Sum256(o.Over)
	tst := must(asn1.Marshal(struct {
		Version        int
		Policy         asn1.ObjectIdentifier
		MessageImprint struct {
			HashAlgorithm algorithm
			HashedMessage []byte
		}
		SerialNumber *big.Int
		GenTime      time.Time `asn1:"generalized"`
	}{1, asn1.ObjectIdentifier{1, 2, 3, 4}, struct {
		HashAlgorithm algorithm
		HashedMessage []byte
	}{algorithm{oidSHA256}, imprint[:]}, big.NewInt(7), o.Time.UTC()}))

	contentType := OIDTSTInfo
	if o.AttrContentType != nil {
		contentType = o.AttrContentType
	}
	digest := sha256.Sum256(tst)
	if o.WrongDigest {
		digest = sha256.Sum256(append(tst, 0))
	}
	attrs := append(attribute(oidContentType, must(asn1.Marshal(contentType))), attribute(oidMessageDigest, must(asn1.Marshal(digest[:])))...)
	// The signature is over the attributes as a SET; in the signer info they carry [0].
	sum := sha256.Sum256(set(attrs))
	sig := must(ecdsa.SignASN1(rand.Reader, a.Key, sum[:]))
	sid := must(asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: a.Cert.RawIssuer}, a.Cert.SerialNumber}))
	signer := must(asn1.Marshal(struct {
		Version            int
		SID                asn1.RawValue
		DigestAlgorithm    algorithm
		SignedAttrs        asn1.RawValue
		SignatureAlgorithm algorithm
		Signature          []byte
	}{1, asn1.RawValue{FullBytes: sid}, algorithm{oidSHA256}, asn1.RawValue{FullBytes: wrap(asn1.ClassContextSpecific, 0, attrs)}, algorithm{oidECDSASHA256}, sig}))
	signers := signer
	if o.TwoSigners {
		signers = append(append([]byte{}, signer...), signer...)
	}

	eType := OIDTSTInfo
	if o.EContentType != nil {
		eType = o.EContentType
	}
	sd := must(asn1.Marshal(struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		Encap            struct {
			Type    asn1.ObjectIdentifier
			Content asn1.RawValue
		}
		Certificates asn1.RawValue
		SignerInfos  asn1.RawValue
	}{3, asn1.RawValue{FullBytes: set(must(asn1.Marshal(algorithm{oidSHA256})))}, struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{eType, asn1.RawValue{FullBytes: wrap(asn1.ClassContextSpecific, 0, must(asn1.Marshal(tst)))}},
		asn1.RawValue{FullBytes: wrap(asn1.ClassContextSpecific, 0, a.Cert.Raw)},
		asn1.RawValue{FullBytes: set(signers)}}))
	token := must(asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oidSignedData, asn1.RawValue{FullBytes: wrap(asn1.ClassContextSpecific, 0, sd)}}))
	return must(asn1.Marshal(struct {
		Status struct{ Status int }
		Token  asn1.RawValue
	}{struct{ Status int }{o.Status}, asn1.RawValue{FullBytes: token}}))
}
