package trustroot

import (
	"strings"
	"testing"
	"time"
)

func TestEmbeddedRootsParse(t *testing.T) {
	for name, data := range map[string][]byte{"production": Production, "staging": Staging} {
		r, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(r.Tlogs) == 0 || len(r.Ctlogs) == 0 || len(r.CertificateAuthorities) == 0 || len(r.TimestampAuthorities) == 0 {
			t.Fatalf("%s: %+v", name, r)
		}
		for _, a := range r.CertificateAuthorities {
			if len(a.Chain) == 0 {
				t.Fatalf("%s: %s has no chain", name, a.Name)
			}
		}
	}
}

func TestFindLog(t *testing.T) {
	r, _ := Parse(Production)
	l := FindLog(r.Tlogs, r.Tlogs[0].KeyID)
	if l == nil || l.BaseURL != r.Tlogs[0].BaseURL {
		t.Fatal("did not find the first log by its key ID")
	}
	if FindLog(r.Tlogs, []byte("nope")) != nil {
		t.Fatal("found a log for an unknown key ID")
	}
}

func TestWindow(t *testing.T) {
	s := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	e := s.Add(time.Hour)
	open := Window{Start: s}
	closed := Window{Start: s, End: &e}
	for _, c := range []struct {
		w    Window
		t    time.Time
		want bool
	}{
		{open, s, true}, {open, s.Add(-time.Nanosecond), false}, {open, s.AddDate(10, 0, 0), true},
		{closed, s, true}, {closed, e, true}, {closed, e.Add(time.Nanosecond), false}, {closed, s.Add(-time.Nanosecond), false},
	} {
		if got := c.w.Contains(c.t); got != c.want {
			t.Errorf("%v in %v: %v", c.t, c.w, got)
		}
	}
}

func TestRefused(t *testing.T) {
	prod := string(Production)
	for name, doc := range map[string]string{
		"not json":      prod[:30],
		"no media type": strings.Replace(prod, `"mediaType"`, `"x"`, 1),
		"no tlog start": strings.Replace(prod, `"start": "2021-01-12T11:53:27Z"`, `"x": "2021-01-12T11:53:27Z"`, 1),
		"bad tlog key":  strings.Replace(prod, `"rawBytes": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr`, `"rawBytes": "MFkw`, 1),
		"bad cert":      strings.Replace(prod, `"rawBytes": "MIIB+DCCAX6gAwIBAgITNVkDZoCiofPD`, `"rawBytes": "AAAA`, 1),
	} {
		if doc == prod {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
