// Package trustroot reads a Sigstore trusted root: the certificate authorities, transparency
// logs, certificate transparency logs and timestamp authorities a verifier trusts, each with the
// period it is trusted for.
package trustroot

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type validity struct {
	Start *time.Time `json:"start"`
	End   *time.Time `json:"end"`
}

type rawCert struct {
	RawBytes []byte `json:"rawBytes"`
}

type jsonLog struct {
	BaseURL       string `json:"baseUrl"`
	HashAlgorithm string `json:"hashAlgorithm"`
	PublicKey     struct {
		RawBytes   []byte   `json:"rawBytes"`
		KeyDetails string   `json:"keyDetails"`
		ValidFor   validity `json:"validFor"`
	} `json:"publicKey"`
	LogID struct {
		KeyID []byte `json:"keyId"`
	} `json:"logId"`
}

type jsonAuthority struct {
	Subject struct {
		Organization string `json:"organization"`
		CommonName   string `json:"commonName"`
	} `json:"subject"`
	URI       string `json:"uri"`
	CertChain struct {
		Certificates []rawCert `json:"certificates"`
	} `json:"certChain"`
	ValidFor validity `json:"validFor"`
}

type jsonRoot struct {
	MediaType              string          `json:"mediaType"`
	Tlogs                  []jsonLog       `json:"tlogs"`
	Ctlogs                 []jsonLog       `json:"ctlogs"`
	CertificateAuthorities []jsonAuthority `json:"certificateAuthorities"`
	TimestampAuthorities   []jsonAuthority `json:"timestampAuthorities"`
}

// Window is a period of trust. A missing end means the authority is still trusted.
type Window struct {
	Start time.Time
	End   *time.Time
}

// Contains reports whether t falls in the window, both ends included.
func (w Window) Contains(t time.Time) bool {
	return !t.Before(w.Start) && (w.End == nil || !t.After(*w.End))
}

// Log is a transparency or certificate transparency log.
type Log struct {
	BaseURL string
	KeyID   []byte
	Key     crypto.PublicKey
	// KeyDetails names the key's algorithm, such as PKIX_ECDSA_P256_SHA_256 or PKIX_ED25519.
	KeyDetails string
	Window     Window
}

// Authority is a certificate or timestamp authority: a chain, leaf or intermediate first and
// root last.
type Authority struct {
	Name   string
	URI    string
	Chain  []*x509.Certificate
	Window Window
}

type Root struct {
	Tlogs                  []Log
	Ctlogs                 []Log
	CertificateAuthorities []Authority
	TimestampAuthorities   []Authority
}

func window(v validity, what string) (Window, error) {
	if v.Start == nil {
		return Window{}, fmt.Errorf("%s has no start to its validity", what)
	}
	return Window{Start: *v.Start, End: v.End}, nil
}

// parseKey reads a log's key: SubjectPublicKeyInfo, or a bare PKCS#1 RSA key where the key
// details say PKCS1_ (some staging logs publish those).
func parseKey(der []byte, details string) (crypto.PublicKey, error) {
	if strings.HasPrefix(details, "PKCS1_") {
		return x509.ParsePKCS1PublicKey(der)
	}
	return x509.ParsePKIXPublicKey(der)
}

func logs(in []jsonLog, kind string) ([]Log, error) {
	var out []Log
	for i, l := range in {
		w, err := window(l.PublicKey.ValidFor, fmt.Sprintf("%s %d (%s)", kind, i, l.BaseURL))
		if err != nil {
			return nil, err
		}
		key, err := parseKey(l.PublicKey.RawBytes, l.PublicKey.KeyDetails)
		if err != nil {
			return nil, fmt.Errorf("%s %d (%s): its key does not parse: %w", kind, i, l.BaseURL, err)
		}
		out = append(out, Log{BaseURL: l.BaseURL, KeyID: l.LogID.KeyID, Key: key, KeyDetails: l.PublicKey.KeyDetails, Window: w})
	}
	return out, nil
}

func authorities(in []jsonAuthority, kind string) ([]Authority, error) {
	var out []Authority
	for i, a := range in {
		name := a.Subject.CommonName
		if name == "" {
			name = a.URI
		}
		w, err := window(a.ValidFor, fmt.Sprintf("%s %d (%s)", kind, i, name))
		if err != nil {
			return nil, err
		}
		auth := Authority{Name: name, URI: a.URI, Window: w}
		for j, c := range a.CertChain.Certificates {
			cert, err := x509.ParseCertificate(c.RawBytes)
			if err != nil {
				return nil, fmt.Errorf("%s %d (%s), certificate %d: %w", kind, i, name, j, err)
			}
			auth.Chain = append(auth.Chain, cert)
		}
		if len(auth.Chain) == 0 {
			return nil, fmt.Errorf("%s %d (%s) has no certificates", kind, i, name)
		}
		out = append(out, auth)
	}
	return out, nil
}

// Parse reads a trusted root.
func Parse(data []byte) (*Root, error) {
	var j jsonRoot
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("not a trusted root: %w", err)
	}
	if j.MediaType == "" {
		return nil, errors.New("not a trusted root: no mediaType")
	}
	r := &Root{}
	var err error
	if r.Tlogs, err = logs(j.Tlogs, "transparency log"); err != nil {
		return nil, err
	}
	if r.Ctlogs, err = logs(j.Ctlogs, "certificate transparency log"); err != nil {
		return nil, err
	}
	if r.CertificateAuthorities, err = authorities(j.CertificateAuthorities, "certificate authority"); err != nil {
		return nil, err
	}
	if r.TimestampAuthorities, err = authorities(j.TimestampAuthorities, "timestamp authority"); err != nil {
		return nil, err
	}
	return r, nil
}

// FindLog returns the log with this key ID, or nil.
func FindLog(logs []Log, keyID []byte) *Log {
	for i := range logs {
		if string(logs[i].KeyID) == string(keyID) {
			return &logs[i]
		}
	}
	return nil
}
