package fakes

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// ContainsJWS reports whether text holds a compact JWS/JWT/JWE. Every
// occurrence of "eyJ" (base64url of `{"`) is a candidate header: the
// base64url run from there up to the next dot is decoded and counts only if it
// is a JSON object with an "alg" member, as every JOSE header must have. That
// makes it stricter than a bare strings.Contains(text, "eyJ"), which flakes on
// random base64 (key ids, thumbprints, hashes), yet it still catches a token
// after any prefix or escape (`t%3D`, `%22`, `\n`, `<`), directly after random
// base64 that itself contains "eyJ", and in any shape: header.payload
// fragments, detached header..sig, and JWE header..iv.ct.tag. Random base64url
// that merely contains "eyJ" does not decode to a JSON header, so it never hits.
func ContainsJWS(text string) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], "eyJ")
		if i < 0 {
			return false
		}
		start := from + i
		from = start + 1 // every occurrence, including ones inside an earlier run
		end := start
		for end < len(text) && isB64URL(text[end]) {
			end++
		}
		if end == len(text) || text[end] != '.' {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(text[start:end])
		if err != nil {
			continue
		}
		var h map[string]any
		if json.Unmarshal(b, &h) != nil {
			continue
		}
		if _, ok := h["alg"]; ok {
			return true
		}
	}
}

func isB64URL(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}
