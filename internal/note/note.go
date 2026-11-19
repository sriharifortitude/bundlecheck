// Package note reads and verifies the signed checkpoints transparency logs publish: the C2SP
// signed-note format (https://c2sp.org/signed-note) around a checkpoint body
// (https://c2sp.org/tlog-checkpoint) giving the log's origin, size and root hash.
package note

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Signature is one signature line: "— name base64(keyhint || signature)".
type Signature struct {
	Name string
	Hint [4]byte
	Sig  []byte
}

// Checkpoint is a parsed signed checkpoint.
type Checkpoint struct {
	// Text is what the signatures sign: the body, through its final newline.
	Text       string
	Origin     string
	Size       int64
	RootHash   []byte
	Signatures []Signature
}

// MaxSize bounds a checkpoint; real ones are a few hundred bytes.
const MaxSize = 1 << 16

const sigPrefix = "— "

// Parse reads a signed checkpoint.
func Parse(envelope string) (*Checkpoint, error) {
	if len(envelope) > MaxSize {
		return nil, errors.New("the checkpoint is too large")
	}
	text, sigs, found := strings.Cut(envelope, "\n\n")
	if !found {
		return nil, errors.New("the checkpoint has no blank line between its text and its signatures")
	}
	text += "\n"
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 3 {
		return nil, errors.New("a checkpoint needs an origin, a size and a root hash")
	}
	c := &Checkpoint{Text: text, Origin: lines[0]}
	if c.Origin == "" {
		return nil, errors.New("the checkpoint has no origin")
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || size < 0 || lines[1] != strconv.FormatInt(size, 10) {
		return nil, fmt.Errorf("the checkpoint's size %q is not a number", lines[1])
	}
	c.Size = size
	if c.RootHash, err = base64.StdEncoding.DecodeString(lines[2]); err != nil || len(c.RootHash) == 0 {
		return nil, fmt.Errorf("the checkpoint's root hash %q is not base64", lines[2])
	}
	if sigs == "" {
		return nil, errors.New("the checkpoint is not signed")
	}
	if !strings.HasSuffix(sigs, "\n") {
		return nil, errors.New("the checkpoint's signatures do not end with a newline")
	}
	for _, line := range strings.Split(strings.TrimSuffix(sigs, "\n"), "\n") {
		rest, ok := strings.CutPrefix(line, sigPrefix)
		if !ok {
			return nil, fmt.Errorf("%q is not a signature line", line)
		}
		name, encoded, ok := strings.Cut(rest, " ")
		if !ok || name == "" || strings.Contains(encoded, " ") {
			return nil, fmt.Errorf("signature line %q is not a name and a signature", line)
		}
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(raw) < 5 {
			return nil, fmt.Errorf("the signature by %s is not base64 of a key hint and a signature", name)
		}
		s := Signature{Name: name, Sig: raw[4:]}
		copy(s.Hint[:], raw[:4])
		c.Signatures = append(c.Signatures, s)
	}
	if len(c.Signatures) == 0 {
		return nil, errors.New("the checkpoint is not signed")
	}
	return c, nil
}

// Verify checks that the log with this key and key ID signed the checkpoint. A checkpoint can
// carry other signatures too (witnesses' cosignatures), which are ignored; it is enough that one
// signature with the log's key hint verifies.
func (c *Checkpoint) Verify(key crypto.PublicKey, keyID []byte) error {
	if len(keyID) < 4 {
		return errors.New("the log's key ID is too short")
	}
	tried := false
	for _, s := range c.Signatures {
		if !bytes.Equal(s.Hint[:], keyID[:4]) {
			continue
		}
		tried = true
		if verify(key, []byte(c.Text), s.Sig) {
			return nil
		}
	}
	if !tried {
		return errors.New("no signature on the checkpoint has the log's key hint")
	}
	return errors.New("the log's signature on the checkpoint does not verify")
}

func verify(key crypto.PublicKey, text, sig []byte) bool {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(k, text, sig)
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(text)
		return ecdsa.VerifyASN1(k, sum[:], sig)
	}
	return false
}
