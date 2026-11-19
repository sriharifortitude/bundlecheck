// Package tsa verifies RFC 3161 timestamps: a timestamp authority's signed statement that it saw
// a hash at a time. Sigstore bundles carry them over a signature, so that the time comes from an
// authority rather than from the log; Rekor v2 entries have no time of their own.
package tsa

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"time"
)

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type encapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo encapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    algorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm algorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type messageImprint struct {
	HashAlgorithm algorithmIdentifier
	HashedMessage []byte
}

type tstInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprint
	SerialNumber   *big.Int
	GenTime        time.Time     `asn1:"generalized"`
	Accuracy       asn1.RawValue `asn1:"optional"`
	Ordering       bool          `asn1:"optional"`
	Nonce          *big.Int      `asn1:"optional"`
	TSA            asn1.RawValue `asn1:"optional,explicit,tag:0"`
	Extensions     asn1.RawValue `asn1:"optional,tag:1"`
}

// Timestamp is a parsed timestamp token, not yet verified.
type Timestamp struct {
	Time time.Time
	// Hash and Imprint are what the authority says it saw: the hash algorithm and the hash.
	Hash    crypto.Hash
	Imprint []byte
	// Certificates are those the token carries, if any.
	Certificates []*x509.Certificate

	signer   signerInfo
	tstBytes []byte
}

func hashFor(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, true
	case oid.Equal(oidSHA384):
		return crypto.SHA384, true
	case oid.Equal(oidSHA512):
		return crypto.SHA512, true
	}
	return 0, false
}

func newHash(h crypto.Hash) hash.Hash {
	switch h {
	case crypto.SHA384:
		return sha512.New384()
	case crypto.SHA512:
		return sha512.New()
	}
	return sha256.New()
}

func sum(h crypto.Hash, data []byte) []byte {
	d := newHash(h)
	d.Write(data)
	return d.Sum(nil)
}

// strict unmarshals der into v and refuses trailing bytes.
func strict(der []byte, v any, params ...string) error {
	var rest []byte
	var err error
	if len(params) > 0 {
		rest, err = asn1.UnmarshalWithParams(der, v, params[0])
	} else {
		rest, err = asn1.Unmarshal(der, v)
	}
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("trailing data")
	}
	return nil
}

type pkiStatusInfo struct {
	Status       int
	StatusString asn1.RawValue  `asn1:"optional"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

type timeStampResp struct {
	Status         pkiStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

// ParseResponse reads a DER TimeStampResp, which is what a Sigstore bundle carries: a status,
// then the token. Only a granted response (status 0, or 1 "granted with modifications") holds a
// token to verify.
func ParseResponse(der []byte) (*Timestamp, error) {
	var resp timeStampResp
	if err := strict(der, &resp); err != nil {
		return nil, fmt.Errorf("not a timestamp response: %w", err)
	}
	if resp.Status.Status != 0 && resp.Status.Status != 1 {
		return nil, fmt.Errorf("the timestamp authority refused the request (status %d)", resp.Status.Status)
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		return nil, errors.New("the timestamp response holds no token")
	}
	return Parse(resp.TimeStampToken.FullBytes)
}

// Parse reads a DER timestamp token (a CMS ContentInfo holding SignedData over a TSTInfo).
func Parse(der []byte) (*Timestamp, error) {
	var ci contentInfo
	if err := strict(der, &ci); err != nil {
		return nil, fmt.Errorf("not a timestamp token: %w", err)
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, errors.New("the timestamp token is not CMS SignedData")
	}
	var sd signedData
	if err := strict(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("the timestamp's SignedData does not parse: %w", err)
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidTSTInfo) {
		return nil, errors.New("the timestamp's content is not a TSTInfo")
	}
	if len(sd.SignerInfos) != 1 {
		return nil, fmt.Errorf("the timestamp has %d signers, not one", len(sd.SignerInfos))
	}
	var info tstInfo
	if err := strict(sd.EncapContentInfo.EContent, &info); err != nil {
		return nil, fmt.Errorf("the TSTInfo does not parse: %w", err)
	}
	h, ok := hashFor(info.MessageImprint.HashAlgorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("the timestamp's hash algorithm %v is not supported", info.MessageImprint.HashAlgorithm.Algorithm)
	}
	ts := &Timestamp{Time: info.GenTime, Hash: h, Imprint: info.MessageImprint.HashedMessage, signer: sd.SignerInfos[0], tstBytes: sd.EncapContentInfo.EContent}
	if len(sd.Certificates.Bytes) > 0 {
		certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a certificate in the timestamp does not parse: %w", err)
		}
		ts.Certificates = certs
	}
	return ts, nil
}

// Covers reports whether the timestamp is over these bytes.
func (ts *Timestamp) Covers(data []byte) bool {
	return bytes.Equal(sum(ts.Hash, data), ts.Imprint)
}

// CheckSignature checks the timestamp's signature with the given certificate's key. When the
// signer info has signed attributes, as RFC 3161 tokens do, the signature is over those, and they
// must name the TSTInfo's type and hash.
func (ts *Timestamp) CheckSignature(cert *x509.Certificate) error {
	si := ts.signer
	h, ok := hashFor(si.DigestAlgorithm.Algorithm)
	if !ok {
		return fmt.Errorf("the timestamp's digest algorithm %v is not supported", si.DigestAlgorithm.Algorithm)
	}
	signed := ts.tstBytes
	if len(si.SignedAttrs.FullBytes) > 0 {
		// The [0] IMPLICIT SET holds the attributes back to back.
		var attrs []attribute
		for rest := si.SignedAttrs.Bytes; len(rest) > 0; {
			var a attribute
			var err error
			if rest, err = asn1.Unmarshal(rest, &a); err != nil {
				return fmt.Errorf("the timestamp's signed attributes do not parse: %w", err)
			}
			attrs = append(attrs, a)
		}
		var digest []byte
		var contentType asn1.ObjectIdentifier
		for _, a := range attrs {
			switch {
			case a.Type.Equal(oidMessageDigest):
				if _, err := asn1.Unmarshal(a.Values.Bytes, &digest); err != nil {
					return errors.New("the timestamp's message-digest attribute does not parse")
				}
			case a.Type.Equal(oidContentType):
				if _, err := asn1.Unmarshal(a.Values.Bytes, &contentType); err != nil {
					return errors.New("the timestamp's content-type attribute does not parse")
				}
			}
		}
		if !contentType.Equal(oidTSTInfo) {
			return errors.New("the timestamp's signed attributes do not name a TSTInfo")
		}
		if !bytes.Equal(digest, sum(h, ts.tstBytes)) {
			return errors.New("the timestamp's signed attributes are over a different TSTInfo")
		}
		// The signature is over the attributes encoded as a SET, not with the [0] tag they carry.
		signed = append([]byte{0x31}, si.SignedAttrs.FullBytes[1:]...)
	}
	digest := sum(h, signed)
	switch k := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, digest, si.Signature) {
			return nil
		}
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(k, h, digest, si.Signature) == nil {
			return nil
		}
	case ed25519.PublicKey:
		if ed25519.Verify(k, signed, si.Signature) {
			return nil
		}
	default:
		return errors.New("the timestamp authority's key type is not supported")
	}
	return errors.New("the timestamp's signature does not verify with the authority's certificate")
}
