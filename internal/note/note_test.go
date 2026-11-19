package note

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

const body = "example.com/log\n42\nqUPu7h4Nkl9xXnHGWy+2BOtMt5c9Tqh/IWBVzOEAWpw=\n"

func line(name string, hint []byte, sig []byte) string {
	return "— " + name + " " + base64.StdEncoding.EncodeToString(append(append([]byte{}, hint...), sig...)) + "\n"
}

func edKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, []byte) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(pub)
	return pub, priv, id[:]
}

func TestEd25519(t *testing.T) {
	pub, priv, id := edKey(t)
	env := body + "\n" + line("example.com/log", id[:4], ed25519.Sign(priv, []byte(body)))
	c, err := Parse(env)
	if err != nil {
		t.Fatal(err)
	}
	if c.Origin != "example.com/log" || c.Size != 42 || len(c.RootHash) != 32 || c.Text != body {
		t.Fatalf("parsed %+v", c)
	}
	if err := c.Verify(pub, id); err != nil {
		t.Fatal(err)
	}
	other, _, otherID := edKey(t)
	if c.Verify(other, id) == nil {
		t.Error("verified with another key")
	}
	if c.Verify(pub, otherID) == nil {
		t.Error("verified with another key ID's hint")
	}
}

func TestECDSA(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	id := []byte{9, 8, 7, 6, 5}
	c, err := Parse(body + "\n" + line("log", id[:4], sig))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(&k.PublicKey, id); err != nil {
		t.Fatal(err)
	}
}

// Witnesses add cosignatures; the log's own signature may come in any position.
func TestCosignaturesIgnored(t *testing.T) {
	pub, priv, id := edKey(t)
	_, wpriv, wid := edKey(t)
	env := body + "\n" + line("witness", wid[:4], ed25519.Sign(wpriv, []byte(body))) + line("log", id[:4], ed25519.Sign(priv, []byte(body)))
	c, err := Parse(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(pub, id); err != nil {
		t.Fatal(err)
	}
}

// A bad signature with the right hint must not be excused by a good one elsewhere being
// absent; and a signature over other text must fail.
func TestWrongText(t *testing.T) {
	pub, priv, id := edKey(t)
	other := strings.Replace(body, "42", "43", 1)
	c, err := Parse(other + "\n" + line("log", id[:4], ed25519.Sign(priv, []byte(body))))
	if err != nil {
		t.Fatal(err)
	}
	if c.Verify(pub, id) == nil {
		t.Fatal("a signature over another size verified")
	}
}

func TestMalformed(t *testing.T) {
	_, priv, id := edKey(t)
	sig := line("log", id[:4], ed25519.Sign(priv, []byte(body)))
	for name, env := range map[string]string{
		"no blank line":    body + sig,
		"unsigned":         body + "\n",
		"no final newline": body + "\n" + strings.TrimSuffix(sig, "\n"),
		"no origin":        "\n42\nqUPu7h4Nkl9xXnHGWy+2BOtMt5c9Tqh/IWBVzOEAWpw=\n\n" + sig,
		"no root":          "example.com/log\n42\n\n" + sig,
		"two lines":        "example.com/log\n42\n\n" + sig,
		"size not number":  "example.com/log\nforty\nqUPu7h4Nkl9xXnHGWy+2BOtMt5c9Tqh/IWBVzOEAWpw=\n\n" + sig,
		"size leading 0":   "example.com/log\n042\nqUPu7h4Nkl9xXnHGWy+2BOtMt5c9Tqh/IWBVzOEAWpw=\n\n" + sig,
		"negative size":    "example.com/log\n-1\nqUPu7h4Nkl9xXnHGWy+2BOtMt5c9Tqh/IWBVzOEAWpw=\n\n" + sig,
		"root not base64":  "example.com/log\n42\n!!!\n\n" + sig,
		"not a sig line":   body + "\n" + "- log abc\n",
		"sig too short":    body + "\n" + "— log " + base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4}) + "\n",
		"sig not base64":   body + "\n" + "— log !!!\n",
		"no name":          body + "\n" + "—  " + base64.StdEncoding.EncodeToString(make([]byte, 9)) + "\n",
		"extra field":      body + "\n" + "— log AAAAAAAA AAAA\n",
		"too large":        strings.Repeat("x", MaxSize+1),
	} {
		if _, err := Parse(env); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// A checkpoint with its signatures cut off says so, rather than complaining about newlines.
	if _, err := Parse(body + "\n"); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("unsigned: %v", err)
	}
}

func TestShortKeyID(t *testing.T) {
	pub, priv, _ := edKey(t)
	c, err := Parse(body + "\n" + line("log", []byte{1, 2, 3, 4}, ed25519.Sign(priv, []byte(body))))
	if err != nil {
		t.Fatal(err)
	}
	if c.Verify(pub, []byte{1, 2, 3}) == nil {
		t.Error("a 3-byte key ID was accepted")
	}
	var unsupported crypto.PublicKey = "not a key"
	if c.Verify(unsupported, []byte{1, 2, 3, 4}) == nil {
		t.Error("an unsupported key verified")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(body + "\n— log AAAAAAAAAA==\n")
	f.Fuzz(func(t *testing.T, env string) {
		c, err := Parse(env)
		if err != nil {
			return
		}
		if c.Text+"\n" != env[:len(c.Text)+1] || len(c.Signatures) == 0 {
			t.Fatalf("parsed text %q from %q", c.Text, env)
		}
	})
}
