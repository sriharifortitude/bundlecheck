package bundle

import (
	"strings"
	"testing"
)

const minimal = `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",
 "verificationMaterial":{"certificate":{"rawBytes":"AAAA"},
  "tlogEntries":[{"logIndex":"25915956","logId":{"keyId":"wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="},
   "kindVersion":{"kind":"hashedrekord","version":"0.0.1"},"integratedTime":1717000000,
   "inclusionProof":{"logIndex":"3751694","rootHash":"AAAA","treeSize":"3751695","hashes":["AAAA"],"checkpoint":{"envelope":"x"}},
   "canonicalizedBody":"e30="}]},
 "messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":"AAAA"},"signature":"AAAA"}}`

func TestParse(t *testing.T) {
	b, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	e := b.VerificationMaterial.TlogEntries[0]
	// 64-bit integers come as strings or numbers.
	if e.LogIndex != 25915956 || e.IntegratedTime != 1717000000 || e.InclusionProof.TreeSize != 3751695 {
		t.Fatalf("%+v", e)
	}
	if string(e.CanonicalizedBody) != "{}" || b.Version() != "0.3" || len(b.Certificates()) != 1 {
		t.Fatalf("%+v", b)
	}
}

func TestVersions(t *testing.T) {
	for media, v := range map[string]string{MediaV01: "0.1", MediaV02: "0.2", MediaV03: "0.3", MediaV03b: "0.3", "application/json": ""} {
		if got := (&Bundle{MediaType: media}).Version(); got != v {
			t.Errorf("%s: %q", media, got)
		}
	}
}

func TestRefused(t *testing.T) {
	r := strings.NewReplacer
	for name, doc := range map[string]string{
		"unknown version": r("bundle.v0.3+json", "bundle.v9+json").Replace(minimal),
		"both contents":   r(`"messageSignature"`, `"dsseEnvelope":{"payload":"","payloadType":"x","signatures":[]},"messageSignature"`).Replace(minimal),
		"no content":      r(`"messageSignature"`, `"other"`).Replace(minimal),
		"no material":     r(`"certificate"`, `"other"`).Replace(minimal),
		"two materials":   r(`"certificate"`, `"publicKey":{"hint":"x"},"certificate"`).Replace(minimal),
		"empty chain":     r(`"certificate":{"rawBytes":"AAAA"}`, `"x509CertificateChain":{"certificates":[]}`).Replace(minimal),
		"negative index":  r(`"25915956"`, `"-1"`).Replace(minimal),
		"negative proof":  r(`"3751694"`, `"-1"`).Replace(minimal),
		"negative size":   r(`"3751695"`, `"-5"`).Replace(minimal),
		"index not int":   r(`"25915956"`, `"1.5"`).Replace(minimal),
		"bad base64":      r(`"signature":"AAAA"`, `"signature":"A!AA"`).Replace(minimal),
		"not json":        minimal[:40],
		"too large":       minimal + strings.Repeat(" ", MaxSize),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestChainCertificates(t *testing.T) {
	doc := strings.Replace(minimal, `"certificate":{"rawBytes":"AAAA"}`, `"x509CertificateChain":{"certificates":[{"rawBytes":"AAAA"},{"rawBytes":"AQID"}]}`, 1)
	b, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	c := b.Certificates()
	if len(c) != 2 || len(c[1]) != 3 {
		t.Fatalf("%v", c)
	}
	if (&Bundle{}).Certificates() != nil {
		t.Error("a key bundle has certificates")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(minimal))
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Parse(data)
		if err != nil {
			return
		}
		if b.Version() == "" || (b.MessageSignature == nil) == (b.DSSEEnvelope == nil) {
			t.Fatal("parsed an invalid bundle")
		}
	})
}
