package fakes

import "regexp"

// compactJWS matches the shape of a compact JWS/JWT: a base64url JSON header
// ("eyJ" is base64url of `{"`) at a token boundary, then a payload segment and
// a second dot. The signature segment is deliberately not required, so an
// unsecured alg=none token (header.payload.) is caught too. The leading
// boundary rejects "eyJ" that merely sits inside a longer base64url value
// (key ids, thumbprints, hashes), which appears by chance in random data.
var compactJWS = regexp.MustCompile(`(^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.`)

// ContainsJWS reports whether text holds something shaped like a compact
// JWS/JWT. Tests use it for "no token reaches the logs or audit rows" checks
// instead of a bare strings.Contains(text, "eyJ"), which flakes on random
// base64 and so would push people to weaken the check.
func ContainsJWS(text string) bool { return compactJWS.MatchString(text) }
