package fakes

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
)

// jwsHeader finds every candidate compact JWS/JWE header: "eyJ" (base64url of
// `{"`) followed by base64url up to the first dot.
var jwsHeader = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.`)

// ContainsJWS reports whether text holds a compact JWS/JWT/JWE. Each
// "eyJ...<dot>" candidate is base64url-decoded and counts only if it is a JSON
// object with an "alg" member, as every JOSE header must have. That makes it
// stricter than a bare strings.Contains(text, "eyJ"), which flakes on random
// base64 (key ids, thumbprints, hashes), yet it still catches a token after
// any prefix or escape (`t%3D`, `%22`, `\n`, `<`) and any shape: header.payload
// fragments, detached header..sig, and JWE header..iv.ct.tag. Random base64url
// that merely contains "eyJ" does not decode to a JSON header, so it never hits.
func ContainsJWS(text string) bool {
	for _, loc := range jwsHeader.FindAllStringIndex(text, -1) {
		b, err := base64.RawURLEncoding.DecodeString(text[loc[0] : loc[1]-1])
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
	return false
}
