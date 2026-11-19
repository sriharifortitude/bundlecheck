// Package cli is bundlecheck's command line.
package cli

import (
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sriharifortitude/bundlecheck/internal/bundle"
	"github.com/sriharifortitude/bundlecheck/internal/trustroot"
	"github.com/sriharifortitude/bundlecheck/internal/verify"
)

// Version is set at build time.
var Version = "dev"

const usage = `bundlecheck checks a Sigstore bundle and says which check failed.

usage:
  bundlecheck verify --bundle FILE (--identity ID --issuer URL | --key PEM)
                     [--trusted-root FILE] [--staging] [--json] ARTIFACT|sha256:HEX
  bundlecheck version

verify-bundle takes the same input with the sigstore-conformance suite's flag names
(--certificate-identity, --certificate-oidc-issuer).

exit status: 0 verified, 1 not verified, 2 bad usage or unreadable input.
`

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }

func usageErr(format string, args ...any) error {
	return &exitError{2, fmt.Errorf(format, args...)}
}

// Run runs the command line and returns the exit status.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "verify", "verify-bundle":
		err = runVerify(args[0], args[1:], stdout)
	case "version":
		fmt.Fprintln(stdout, "bundlecheck", Version)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
	default:
		err = usageErr("unknown command %q", args[0])
	}
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, "bundlecheck:", err)
	var e *exitError
	if errors.As(err, &e) {
		return e.code
	}
	return 2
}

func readKey(path string) (crypto.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%s holds no PEM PUBLIC KEY", path)
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

// artifact reads the artifact, or takes a digest: "sha256:" and 64 hex digits, when no file has
// that name, as the conformance protocol has it.
func artifact(arg string) (verify.Artifact, error) {
	if hexDigest, ok := strings.CutPrefix(arg, "sha256:"); ok && len(hexDigest) == 64 {
		if _, err := os.Stat(arg); err != nil {
			if d, err := hex.DecodeString(hexDigest); err == nil {
				return verify.Artifact{Digest: d}, nil
			}
		}
	}
	data, err := os.ReadFile(arg)
	if err != nil {
		return verify.Artifact{}, err
	}
	return verify.Artifact{Data: data}, nil
}

func runVerify(cmd string, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	bundlePath := fs.String("bundle", "", "")
	var identity, issuer string
	fs.StringVar(&identity, "identity", "", "")
	fs.StringVar(&identity, "certificate-identity", "", "")
	fs.StringVar(&issuer, "issuer", "", "")
	fs.StringVar(&issuer, "certificate-oidc-issuer", "", "")
	keyPath := fs.String("key", "", "")
	rootPath := fs.String("trusted-root", "", "")
	staging := fs.Bool("staging", false, "")
	asJSON := fs.Bool("json", false, "")
	if err := fs.Parse(args); err != nil {
		return usageErr("%v", err)
	}
	if fs.NArg() != 1 {
		return usageErr("give exactly one artifact or sha256: digest")
	}
	if *bundlePath == "" {
		return usageErr("--bundle is required")
	}
	pol := verify.Policy{Identity: identity, Issuer: issuer}
	switch {
	case *keyPath != "" && (identity != "" || issuer != ""):
		return usageErr("give --key, or --identity and --issuer, not both")
	case *keyPath != "":
		k, err := readKey(*keyPath)
		if err != nil {
			return usageErr("reading the key: %v", err)
		}
		pol.Key = k
	case identity == "" || issuer == "":
		return usageErr("give --identity and --issuer, or --key")
	}

	rootJSON := trustroot.Production
	if *staging {
		rootJSON = trustroot.Staging
	}
	if *rootPath != "" {
		data, err := os.ReadFile(*rootPath)
		if err != nil {
			return usageErr("reading the trusted root: %v", err)
		}
		rootJSON = data
	}
	root, err := trustroot.Parse(rootJSON)
	if err != nil {
		// A trusted root that does not parse cannot vouch for anything.
		return &exitError{1, fmt.Errorf("the trusted root: %v", err)}
	}
	art, err := artifact(fs.Arg(0))
	if err != nil {
		return usageErr("reading the artifact: %v", err)
	}
	data, err := os.ReadFile(*bundlePath)
	if err != nil {
		return usageErr("reading the bundle: %v", err)
	}
	b, err := bundle.Parse(data)
	if err != nil {
		return &exitError{1, fmt.Errorf("the bundle: %v", err)}
	}

	report := verify.Verify(b, root, art, pol)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Verified bool          `json:"verified"`
			Steps    []verify.Step `json:"steps"`
		}{report.OK(), report.Steps}); err != nil {
			return err
		}
	} else {
		for _, s := range report.Steps {
			mark := "ok  "
			if !s.OK {
				mark = "FAIL"
			}
			fmt.Fprintf(stdout, "%s %-24s %s\n", mark, s.Name, s.Detail)
		}
	}
	if !report.OK() {
		return &exitError{1, errors.New("not verified")}
	}
	return nil
}
