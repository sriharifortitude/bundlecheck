package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	beaconIdentity = "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main"
	beaconIssuer   = "https://token.actions.githubusercontent.com"
)

// Why each failing case must fail: the first failing step's name, or for input bundlecheck
// refuses before verifying, the start of the error. A case rejected for some other reason is
// a bug even though the suite itself would count it as a pass.
var wantFailure = map[string]string{
	"bundle-empty-certificate-chain_fail":                       "the bundle: the certificate chain is empty",
	"bundle-from-wrong-instance_fail":                           "log entry 1",
	"bundle-invalid-base64-signature_fail":                      "the bundle: not a bundle",
	"bundle-malformed-json_fail":                                "the bundle: not a bundle",
	"bundle-negative-log-index_fail":                            "the bundle: log entry 0 has a negative",
	"bundle-unknown-version_fail":                               "the bundle: media type",
	"bundle-with-root-cert_fail":                                "signing certificate",
	"checkpoint-bad-keyhint_fail":                               "log entry 1",
	"checkpoint-wrong-roothash_fail":                            "log entry 1",
	"dsse-invalid-sig_fail":                                     "signature",
	"dsse-mismatch-envelope_fail":                               "log entry 1",
	"dsse-mismatch-sig_fail":                                    "log entry 1",
	"inclusion-proof-corrupted-hash_fail":                       "log entry 1",
	"incorrect-public-key_fail":                                 "log entry 1",
	"integrated-time-in-future_fail":                            "certificate chain",
	"intoto-expired-certificate_fail":                           "certificate chain",
	"intoto-log-entry-mismatch_fail":                            "log entry 1",
	"intoto-missing-inclusion-proof_fail":                       "log entry 1",
	"intoto-set-outside-signing-cert-validity_fail":             "certificate chain",
	"intoto-tsa-timestamp-outside-cert-validity_fail":           "certificate chain",
	"invalid-checkpoint-signature_fail":                         "log entry 1",
	"invalid-ct-key_fail":                                       "certificate transparency",
	"invalid-inclusion-proof_fail":                              "log entry 1",
	"managed-key-no-key_fail":                                   "signing key",
	"managed-key-wrong-key_fail":                                "reading the key",
	"message-digest-mismatch_fail":                              "artifact",
	"rekor2-checkpoint-missing-log-signature_fail":              "log entry 1",
	"rekor2-checkpoint-missing-origin_fail":                     "log entry 1",
	"rekor2-checkpoint-missing-root-hash_fail":                  "log entry 1",
	"rekor2-checkpoint-missing-size_fail":                       "log entry 1",
	"rekor2-checkpoint-no-matching-signature_fail":              "log entry 1",
	"rekor2-dsse-invalid-sig_fail":                              "signature",
	"rekor2-dsse-mismatch-envelope_fail":                        "log entry 1",
	"rekor2-dsse-mismatch-sig_fail":                             "log entry 1",
	"rekor2-no-inclusion-proof_fail":                            "log entry 1",
	"rekor2-no-timestamp_fail":                                  "trusted time",
	"rekor2-timestamp-outside-trust-root-tsa-validity_fail":     "timestamp 1",
	"rekor2-timestamp-outside-tsa-cert-validity_fail":           "timestamp 1",
	"rekor2-timestamp-payload-mismatch_fail":                    "timestamp 1",
	"rekor2-timestamp-untrusted-tsa-with-embedded-cert_fail":    "timestamp 1",
	"rekor2-timestamp-untrusted-tsa-without-embedded-cert_fail": "timestamp 1",
	"rekor2-timestamp-with-incorrect-time_fail":                 "certificate chain",
	"set-invalid-signature_fail":                                "log entry 1",
	"signature-mismatch_fail":                                   "signature",
	"trust-root-tlog-missing-validity-start_fail":               "the trusted root: transparency log 1",
	"wrong-hashedrekord-artifact_fail":                          "log entry 1",
	"wrong-hashedrekord-cert-and-sig_fail":                      "log entry 1",
	"wrong-hashedrekord-entry_fail":                             "log entry 1",
	"wrong-material_fail":                                       "artifact",
}

// TestConformance runs the sigstore-conformance bundle-verify cases. BUNDLECHECK_CONFORMANCE
// names a checkout of github.com/sigstore/sigstore-conformance; CI pins one.
func TestConformance(t *testing.T) {
	dir := os.Getenv("BUNDLECHECK_CONFORMANCE")
	if dir == "" {
		t.Skip("BUNDLECHECK_CONFORMANCE is not set")
	}
	root := filepath.Join(dir, "test", "assets", "bundle-verify")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		seen++
		name := e.Name()
		t.Run(name, func(t *testing.T) {
			c := filepath.Join(root, name)
			args := []string{"verify-bundle", "--bundle", filepath.Join(c, "bundle.sigstore.json")}
			if _, err := os.Stat(filepath.Join(c, "key.pub")); err == nil {
				args = append(args, "--key", filepath.Join(c, "key.pub"))
			} else {
				args = append(args, "--certificate-identity", beaconIdentity, "--certificate-oidc-issuer", beaconIssuer)
			}
			if _, err := os.Stat(filepath.Join(c, "trusted_root.json")); err == nil {
				args = append(args, "--trusted-root", filepath.Join(c, "trusted_root.json"))
			}
			art := filepath.Join(root, "a.txt")
			if _, err := os.Stat(filepath.Join(c, "artifact")); err == nil {
				art = filepath.Join(c, "artifact")
			}
			var out, errOut bytes.Buffer
			code := Run(append(args, art), &out, &errOut)
			if !strings.HasSuffix(name, "_fail") {
				if code != 0 {
					t.Fatalf("exit %d\n%s%s", code, out.String(), errOut.String())
				}
				return
			}
			want, ok := wantFailure[name]
			if !ok {
				t.Fatalf("a new failing case; add why it fails to wantFailure\n%s%s", out.String(), errOut.String())
			}
			if code == 0 {
				t.Fatalf("verified\n%s", out.String())
			}
			first := ""
			for _, line := range strings.Split(out.String(), "\n") {
				if strings.HasPrefix(line, "FAIL ") {
					first = strings.TrimSpace(strings.TrimPrefix(line, "FAIL "))
					break
				}
			}
			if first != "" {
				if code != 1 {
					t.Fatalf("a failed check exited %d, not 1", code)
				}
				if !strings.HasPrefix(first, want+" ") {
					t.Fatalf("failed first at %q, want step %q\n%s", first, want, out.String())
				}
				return
			}
			if !strings.Contains(errOut.String(), "bundlecheck: "+want) {
				t.Fatalf("refused with %q, want %q", errOut.String(), want)
			}
		})
	}
	if seen < 70 {
		t.Fatalf("only %d cases found under %s", seen, root)
	}
}
