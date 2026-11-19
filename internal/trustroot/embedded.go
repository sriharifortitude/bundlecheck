package trustroot

import _ "embed"

// Production and Staging are snapshots of the trusted roots that Sigstore's public-good and
// staging TUF repositories distributed, copied from sigstore-python 4.5.1's bundled copies
// (sigstore/_store). They are not refreshed: a key added or rotated after the snapshot needs a
// newer one passed with --trusted-root. See docs/adr/0002-embedded-trusted-root.md.
var (
	//go:embed roots/production.json
	Production []byte
	//go:embed roots/staging.json
	Staging []byte
)
