package fakes

import "testing"

func TestContainsJWS(t *testing.T) {
	const thumb = "abcdeyJxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456" // 43 chars, contains eyJ
	if len(thumb) != 43 {
		t.Fatalf("fixture is %d chars, want 43", len(thumb))
	}
	for name, tc := range map[string]struct {
		text string
		want bool
	}{
		"es256 jws":           {"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UifQ.c2lnbmF0dXJl", true},
		"alg none empty sig":  {"eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.", true},
		"in json row":         {`{"token":"eyJhbGciOiJFZERTQSJ9.cGF5bG9hZA.c2ln"}`, true},
		"after bearer":        {"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", true},
		"start of text":       {"eyJhbGciOiJIUzI1NiJ9.e30.x", true},
		"inside word":         {"abcdeyJxyz", false},
		"thumbprint":          {`{"thumbprint":"` + thumb + `"}`, false},
		"hyphen prefixed":     {"ab-eyJxyz.abc.def", false},
		"underscore prefixed": {"ab_eyJxyz.abc.def", false},
		"bare prefix":         {"eyJ", false},
		"single dot":          {"eyJhbGciOiJIUzI1NiJ9.e30", false},
		"empty":               {"", false},
	} {
		if got := ContainsJWS(tc.text); got != tc.want {
			t.Errorf("%s: ContainsJWS(%q) = %v, want %v", name, tc.text, got, tc.want)
		}
	}
}
