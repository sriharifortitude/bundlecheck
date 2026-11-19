package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func write(t *testing.T, name, content string) string {
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUsage(t *testing.T) {
	art := write(t, "a.txt", "x")
	bun := write(t, "b.json", "{}")
	key := write(t, "k.pem", "nope")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	goodKey := write(t, "good.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	for name, args := range map[string][]string{
		"nothing":         nil,
		"unknown command": {"sign"},
		"unknown flag":    {"verify", "--frobnicate", art},
		"no artifact":     {"verify", "--bundle", bun, "--identity", "i", "--issuer", "u"},
		"two artifacts":   {"verify", "--bundle", bun, "--identity", "i", "--issuer", "u", art, art},
		"no bundle":       {"verify", "--identity", "i", "--issuer", "u", art},
		"no identity":     {"verify", "--bundle", bun, "--issuer", "u", art},
		"no issuer":       {"verify", "--bundle", bun, "--identity", "i", art},
		"key and ident":   {"verify", "--bundle", bun, "--key", goodKey, "--identity", "i", art},
		"key and issuer":  {"verify", "--bundle", bun, "--key", goodKey, "--issuer", "u", art},
		"bad key":         {"verify", "--bundle", bun, "--key", key, art},
		"missing key":     {"verify", "--bundle", bun, "--key", key + ".gone", art},
		"missing root":    {"verify", "--bundle", bun, "--identity", "i", "--issuer", "u", "--trusted-root", bun + ".gone", art},
		"missing art":     {"verify", "--bundle", bun, "--identity", "i", "--issuer", "u", art + ".gone"},
		"missing bundle":  {"verify", "--bundle", bun + ".gone", "--identity", "i", "--issuer", "u", art},
	} {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
}

func TestNotVerifiedIsExit1(t *testing.T) {
	art := write(t, "a.txt", "x")
	bun := write(t, "b.json", "{}")
	code, _, errOut := run("verify", "--bundle", bun, "--identity", "i", "--issuer", "u", art)
	if code != 1 || !strings.Contains(errOut, "the bundle") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	root := write(t, "r.json", "{}")
	if code, _, _ := run("verify", "--bundle", bun, "--identity", "i", "--issuer", "u", "--trusted-root", root, art); code != 1 {
		t.Fatalf("an unusable trusted root: exit %d", code)
	}
}

func TestVersionAndHelp(t *testing.T) {
	if code, out, _ := run("version"); code != 0 || !strings.HasPrefix(out, "bundlecheck ") {
		t.Fatalf("%d %q", code, out)
	}
	if code, out, _ := run("--help"); code != 0 || !strings.Contains(out, "usage:") {
		t.Fatalf("%d %q", code, out)
	}
}

func TestArtifactOrDigest(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	h := hex.EncodeToString(sum[:])
	a, err := artifact("sha256:" + h)
	if err != nil || a.Data != nil || !bytes.Equal(a.Digest, sum[:]) {
		t.Fatalf("%v %+v", err, a)
	}
	// Not 64 hex digits, or a file of that name exists: a path.
	for _, arg := range []string{"sha256:" + h[:62], "sha256:" + strings.Repeat("zz", 32)} {
		if _, err := artifact(arg); err == nil {
			t.Errorf("%s was taken as a digest", arg)
		}
	}
	dir := t.TempDir()
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(dir)
	os.WriteFile("sha256:"+h, []byte("file"), 0o600)
	if a, err := artifact("sha256:" + h); err != nil || string(a.Data) != "file" {
		// Windows forbids ':' in file names; there the digest reading is all there is.
		if _, statErr := os.Stat("sha256:" + h); statErr == nil {
			t.Fatalf("a file named like a digest was not read: %v %+v", err, a)
		}
	}
}

func TestReadKey(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	p := write(t, "k.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	got, err := readKey(p)
	if err != nil || !k.PublicKey.Equal(got) {
		t.Fatalf("%v", err)
	}
	cert := write(t, "c.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	if _, err := readKey(cert); err == nil {
		t.Fatal("a CERTIFICATE block was read as a key")
	}
}
