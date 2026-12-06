package harness

import (
	"context"
	"encoding/json"

	"github.com/ethosagent/warden/internal/agentreg"
	"github.com/ethosagent/warden/internal/keys"
)

// RegisterHeadlessTokenAgentKey is RegisterTokenAgentKey for an unattended
// machine: the record has headless issuance on with service owner owner
// (svc:<name>), registered with the public JWK of a key the scenario holds (the
// one the real identity client signs its assertion with). It returns once the
// control plane sees the agent. Needs WithTokenService.
func (h *H) RegisterHeadlessTokenAgentKey(id, owner string, jwk keys.JWK, groups, scopes []string) {
	h.tb.Helper()
	raw, err := json.Marshal(jwk)
	if err != nil {
		h.tb.Fatalf("harness: encode an agent key: %v", err)
	}
	store, closeDB := h.agentStore()
	defer closeDB()
	_, err = store.Create(context.Background(), agentreg.Agent{
		ID: id, DisplayName: id, Keys: []agentreg.Key{{KID: jwk.Kid, JWK: raw}},
		AllowedGroups: groups, AllowedScopes: scopes, HeadlessEnabled: true, ServiceOwner: owner,
	}, "harness")
	if err != nil {
		h.tb.Fatalf("harness: register agent %s: %v", id, err)
	}
	h.awaitRegisteredAgent(id)
}
