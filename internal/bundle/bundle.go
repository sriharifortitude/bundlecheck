// Package bundle reads Sigstore bundles: the signature, what proves who made it and when, and
// the transparency log's record of it. Fields are decoded as Sigstore's protobuf JSON mapping
// writes them: bytes as base64, 64-bit integers as strings.
package bundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The media types of the bundle versions this reads. v0.3 has two spellings.
const (
	MediaV01  = "application/vnd.dev.sigstore.bundle+json;version=0.1"
	MediaV02  = "application/vnd.dev.sigstore.bundle+json;version=0.2"
	MediaV03  = "application/vnd.dev.sigstore.bundle+json;version=0.3"
	MediaV03b = "application/vnd.dev.sigstore.bundle.v0.3+json"
)

// Int64 is a 64-bit integer that protobuf JSON writes as a string, and accepts as a number.
type Int64 int64

func (i *Int64) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("not an integer: %s", b)
	}
	*i = Int64(v)
	return nil
}

type RawBytes struct {
	RawBytes []byte `json:"rawBytes"`
}

type KindVersion struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

type Checkpoint struct {
	Envelope string `json:"envelope"`
}

type InclusionProof struct {
	LogIndex   Int64      `json:"logIndex"`
	RootHash   []byte     `json:"rootHash"`
	TreeSize   Int64      `json:"treeSize"`
	Hashes     [][]byte   `json:"hashes"`
	Checkpoint Checkpoint `json:"checkpoint"`
}

type InclusionPromise struct {
	SignedEntryTimestamp []byte `json:"signedEntryTimestamp"`
}

type TlogEntry struct {
	LogIndex Int64 `json:"logIndex"`
	LogID    struct {
		KeyID []byte `json:"keyId"`
	} `json:"logId"`
	KindVersion       KindVersion       `json:"kindVersion"`
	IntegratedTime    Int64             `json:"integratedTime"`
	InclusionPromise  *InclusionPromise `json:"inclusionPromise"`
	InclusionProof    *InclusionProof   `json:"inclusionProof"`
	CanonicalizedBody []byte            `json:"canonicalizedBody"`
}

type Timestamp struct {
	SignedTimestamp []byte `json:"signedTimestamp"`
}

type VerificationMaterial struct {
	X509CertificateChain *struct {
		Certificates []RawBytes `json:"certificates"`
	} `json:"x509CertificateChain"`
	Certificate *RawBytes `json:"certificate"`
	PublicKey   *struct {
		Hint string `json:"hint"`
	} `json:"publicKey"`
	TlogEntries               []TlogEntry `json:"tlogEntries"`
	TimestampVerificationData *struct {
		RFC3161Timestamps []Timestamp `json:"rfc3161Timestamps"`
	} `json:"timestampVerificationData"`
}

type MessageSignature struct {
	MessageDigest *struct {
		Algorithm string `json:"algorithm"`
		Digest    []byte `json:"digest"`
	} `json:"messageDigest"`
	Signature []byte `json:"signature"`
}

type DSSESignature struct {
	Sig   []byte `json:"sig"`
	KeyID string `json:"keyid"`
}

type DSSEEnvelope struct {
	Payload     []byte          `json:"payload"`
	PayloadType string          `json:"payloadType"`
	Signatures  []DSSESignature `json:"signatures"`
}

type Bundle struct {
	MediaType            string               `json:"mediaType"`
	VerificationMaterial VerificationMaterial `json:"verificationMaterial"`
	MessageSignature     *MessageSignature    `json:"messageSignature"`
	DSSEEnvelope         *DSSEEnvelope        `json:"dsseEnvelope"`
}

// Version is the bundle's version as "0.1", "0.2" or "0.3".
func (b *Bundle) Version() string {
	switch b.MediaType {
	case MediaV01:
		return "0.1"
	case MediaV02:
		return "0.2"
	case MediaV03, MediaV03b:
		return "0.3"
	}
	return ""
}

// MaxSize is the largest bundle read.
const MaxSize = 16 << 20

// Parse decodes a bundle and checks what does not depend on any key: the media type, and that
// it has one kind of content, some verification material and log entries in order.
func Parse(data []byte) (*Bundle, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("larger than %d bytes", MaxSize)
	}
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("not a bundle: %w", err)
	}
	if b.Version() == "" {
		return nil, fmt.Errorf("media type %q is not a bundle version this reads", b.MediaType)
	}
	if (b.MessageSignature == nil) == (b.DSSEEnvelope == nil) {
		return nil, errors.New("a bundle holds either a message signature or a DSSE envelope, and this holds both or neither")
	}
	vm := b.VerificationMaterial
	n := 0
	for _, present := range []bool{vm.X509CertificateChain != nil, vm.Certificate != nil, vm.PublicKey != nil} {
		if present {
			n++
		}
	}
	if n != 1 {
		return nil, errors.New("the verification material must be one certificate chain, certificate or public key")
	}
	if vm.X509CertificateChain != nil && len(vm.X509CertificateChain.Certificates) == 0 {
		return nil, errors.New("the certificate chain is empty")
	}
	for i, e := range vm.TlogEntries {
		if e.LogIndex < 0 || (e.InclusionProof != nil && (e.InclusionProof.LogIndex < 0 || e.InclusionProof.TreeSize < 0)) {
			return nil, fmt.Errorf("log entry %d has a negative index or size", i)
		}
	}
	return &b, nil
}

// Certificates returns the certificates the bundle carries, leaf first, as DER.
func (b *Bundle) Certificates() [][]byte {
	vm := b.VerificationMaterial
	if vm.Certificate != nil {
		return [][]byte{vm.Certificate.RawBytes}
	}
	if vm.X509CertificateChain != nil {
		var out [][]byte
		for _, c := range vm.X509CertificateChain.Certificates {
			out = append(out, c.RawBytes)
		}
		return out
	}
	return nil
}
