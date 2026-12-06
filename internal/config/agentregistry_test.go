package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeGroups(t *testing.T) {
	got, err := NormalizeGroups([]string{" eng ", "Eng", "eng", "ops"})
	if err != nil {
		t.Fatalf("NormalizeGroups: %v", err)
	}
	if want := []string{"Eng", "eng", "ops"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got, err := NormalizeGroups(nil); err != nil || got != nil {
		t.Fatalf("nil in = %v, %v", got, err)
	}
	for name, in := range map[string][]string{
		"empty value": {"a", "  "},
		"too long":    {strings.Repeat("g", 257)},
	} {
		if _, err := NormalizeGroups(in); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestValidateRegisteredAgentsCerts(t *testing.T) {
	jkt := func(c byte) []string { return []string{strings.Repeat(string(c), 43)} }
	fp := func(c byte) string { return strings.Repeat(string(c), 64) }
	agent := func(id string, j byte, certs, revoked []string) RegisteredAgent {
		return RegisteredAgent{ID: id, Status: RegisteredAgentActive, JKT: jkt(j), Certs: certs, RevokedCerts: revoked}
	}
	tooMany := make([]string, MaxRegisteredAgentCerts+1)
	for i := range tooMany {
		tooMany[i] = strings.Repeat("a", 62) + string("0123456789abcdef"[i/16]) + string("0123456789abcdef"[i%16])
	}
	for _, c := range []struct {
		name string
		list []RegisteredAgent
		ok   bool
	}{
		{"none", []RegisteredAgent{agent("a", 'x', nil, nil)}, true},
		{"trusted and revoked", []RegisteredAgent{agent("a", 'x', []string{fp('a')}, []string{fp('b')})}, true},
		{"upper case", []RegisteredAgent{agent("a", 'x', []string{fp('A')}, nil)}, false},
		{"short", []RegisteredAgent{agent("a", 'x', []string{"abc"}, nil)}, false},
		{"not hex", []RegisteredAgent{agent("a", 'x', []string{strings.Repeat("g", 64)}, nil)}, false},
		{"unsorted", []RegisteredAgent{agent("a", 'x', []string{fp('b'), fp('a')}, nil)}, false},
		{"duplicate", []RegisteredAgent{agent("a", 'x', []string{fp('a'), fp('a')}, nil)}, false},
		{"on both lists", []RegisteredAgent{agent("a", 'x', []string{fp('a')}, []string{fp('a')})}, false},
		{"shared by two agents", []RegisteredAgent{agent("a", 'x', []string{fp('a')}, nil), agent("b", 'y', nil, []string{fp('a')})}, false},
		{"over the trusted cap", []RegisteredAgent{agent("a", 'x', tooMany, nil)}, false},
	} {
		err := ValidateRegisteredAgents(c.list)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", c.name, err, c.ok)
		}
		if err != nil && strings.Contains(err.Error(), fp('a')) {
			t.Errorf("%s: the error carries a thumbprint: %v", c.name, err)
		}
	}
}
