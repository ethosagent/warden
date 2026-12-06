package agentreg

import (
	"testing"

	"github.com/ethosagent/warden/internal/identity"
)

// TestServiceSubPrefixMatchesIdentity pins the two copies of the service
// principal prefix (the registry owns it; identity cannot import agentreg
// without a layering violation): the worker refuses an IdP sub with the very
// prefix the registry requires of a service owner.
func TestServiceSubPrefixMatchesIdentity(t *testing.T) {
	if ServiceSubPrefix != identity.ServiceSubPrefix {
		t.Fatalf("agentreg.ServiceSubPrefix %q != identity.ServiceSubPrefix %q", ServiceSubPrefix, identity.ServiceSubPrefix)
	}
}
