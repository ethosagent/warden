package agentregtest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ethosagent/warden/internal/agentreg"
	"github.com/ethosagent/warden/internal/config"
)

const actor = "admin:suite"

// Run exercises a Store against the registry contract. The store must be
// empty and exclusively the suite's. Subtests use disjoint ids and keys, so
// they do not depend on each other, except the last: it fills the store to
// config.MaxRegisteredAgents and must run after the rest.
func Run(t *testing.T, s agentreg.Store) {
	t.Helper()
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		fn   func(*testing.T, context.Context, agentreg.Store)
	}{
		{"RoundTrip", roundTrip},
		{"NormalizesAndDefaults", normalizes},
		{"InvalidWritesNothing", invalidWritesNothing},
		{"DuplicateID", duplicateID},
		{"KeyInUse", keyInUse},
		{"StaleRevisionConflicts", staleRevision},
		{"UpdateReplacesKeys", updateReplacesKeys},
		{"CertThumbprints", certThumbprints},
		{"CertInUse", certInUse},
		{"ForgetRevokedCerts", forgetRevokedCerts},
		{"DisableKeepsRow", disableKeepsRow},
		{"NotFound", notFound},
		{"ResultsAreCopies", resultsAreCopies},
		{"ConcurrentWritersOneWins", concurrentWriters},
		{"RegistryCap", registryCap}, // last: it fills the store
	} {
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, ctx, s) })
	}
}

func base(t *testing.T, id string) agentreg.Agent {
	t.Helper()
	return agentreg.Agent{
		ID:            id,
		AllowedGroups: []string{"eng"},
		Keys:          []agentreg.Key{{JWK: Ed25519JWK(t, id)}},
	}
}

func mustCreate(t *testing.T, ctx context.Context, s agentreg.Store, a agentreg.Agent) agentreg.Agent {
	t.Helper()
	got, err := s.Create(ctx, a, actor)
	if err != nil {
		t.Fatalf("Create(%s): %v", a.ID, err)
	}
	return got
}

func roundTrip(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := agentreg.Agent{
		ID:            "rt:agent-1",
		DisplayName:   "Round Trip",
		OwnerIss:      "https://idp.example",
		OwnerSub:      "sub-1",
		OwnerEmail:    "owner@example.com",
		AllowedGroups: []string{"eng", "ops"},
		AllowedScopes: []string{"repo:read", "tickets.write"},
		Keys: []agentreg.Key{
			{KID: "primary", JWK: Ed25519JWK(t, "rt-a")},
			{JWK: ES256JWK(t)},
		},
	}
	created := mustCreate(t, ctx, s, a)
	if created.Revision != 1 || created.Status != agentreg.StatusActive {
		t.Fatalf("created revision/status = %d/%s, want 1/active", created.Revision, created.Status)
	}
	got, err := s.Get(ctx, a.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !reflect.DeepEqual(got, created) {
		t.Fatalf("Get != Create result:\n got %+v\nwant %+v", got, created)
	}
	if got.CreatedBy != actor || got.UpdatedBy != actor || got.CreatedAt.IsZero() || !got.CreatedAt.Equal(got.UpdatedAt) {
		t.Fatalf("audit fields wrong: %+v", got)
	}
	if got.DisplayName != a.DisplayName || got.OwnerIss != a.OwnerIss || got.OwnerSub != a.OwnerSub ||
		got.OwnerEmail != a.OwnerEmail || !reflect.DeepEqual(got.AllowedGroups, a.AllowedGroups) ||
		!reflect.DeepEqual(got.AllowedScopes, a.AllowedScopes) {
		t.Fatalf("fields did not round-trip: %+v", got)
	}
	if len(got.Keys) != 2 || got.Keys[0].KID != "primary" || got.Keys[0].Alg != "EdDSA" ||
		got.Keys[1].Alg != "ES256" || got.Keys[1].KID != got.Keys[1].JKT {
		t.Fatalf("keys wrong (kid must default to the thumbprint): %+v", got.Keys)
	}
	if tp := agentreg.Thumbprints(got); len(tp) != 2 || tp[0] == tp[1] {
		t.Fatalf("Thumbprints = %v", tp)
	}
	list, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if !contains(list, a.ID) {
		t.Fatalf("List lacks %s", a.ID)
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].ID >= list[i].ID {
			t.Fatalf("List not ordered by id: %s then %s", list[i-1].ID, list[i].ID)
		}
	}
}

func normalizes(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := base(t, "norm-1")
	a.AllowedGroups = []string{" ops ", "eng", "ops", "eng"}
	a.AllowedScopes = []string{"b", "a", "b"}
	got := mustCreate(t, ctx, s, a)
	if !reflect.DeepEqual(got.AllowedGroups, []string{"eng", "ops"}) || !reflect.DeepEqual(got.AllowedScopes, []string{"a", "b"}) {
		t.Fatalf("not normalized: groups=%v scopes=%v", got.AllowedGroups, got.AllowedScopes)
	}
}

func invalidWritesNothing(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := base(t, "inv-1")
	a.Keys[0].JWK = []byte(strings.Replace(string(a.Keys[0].JWK), `{`, `{"d":"AAAA",`, 1))
	_, err := s.Create(ctx, a, actor)
	var ie *agentreg.InvalidError
	if !errors.Is(err, agentreg.ErrInvalid) || !errors.As(err, &ie) || ie.Field != "keys[0].d" {
		t.Fatalf("Create with d = %v, want ErrInvalid at keys[0].d", err)
	}
	if _, err := s.Get(ctx, a.ID); !errors.Is(err, agentreg.ErrNotFound) {
		t.Fatalf("a rejected Create left a row: %v", err)
	}
}

func duplicateID(t *testing.T, ctx context.Context, s agentreg.Store) {
	mustCreate(t, ctx, s, base(t, "dup-1"))
	other := base(t, "dup-1")
	other.Keys[0].JWK = Ed25519JWK(t, "dup-other")
	if _, err := s.Create(ctx, other, actor); !errors.Is(err, agentreg.ErrAlreadyExists) {
		t.Fatalf("second Create(dup-1) = %v, want ErrAlreadyExists", err)
	}
}

func keyInUse(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := mustCreate(t, ctx, s, base(t, "kiu-a"))
	b := base(t, "kiu-b")
	b.Keys[0].JWK = a.Keys[0].JWK
	if _, err := s.Create(ctx, b, actor); !errors.Is(err, agentreg.ErrKeyInUse) {
		t.Fatalf("Create with A's key = %v, want ErrKeyInUse", err)
	}
	if _, err := s.Get(ctx, "kiu-b"); !errors.Is(err, agentreg.ErrNotFound) {
		t.Fatalf("a refused Create left a row: %v", err)
	}
	gotB := mustCreate(t, ctx, s, func() agentreg.Agent { x := base(t, "kiu-b"); return x }())
	gotB.Keys = append(gotB.Keys, a.Keys[0])
	if _, err := s.Update(ctx, gotB, actor); !errors.Is(err, agentreg.ErrKeyInUse) {
		t.Fatalf("Update adding A's key = %v, want ErrKeyInUse", err)
	}
	// The failed update changed nothing, not even the revision.
	after, err := s.Get(ctx, "kiu-b")
	if err != nil || after.Revision != 1 || len(after.Keys) != 1 {
		t.Fatalf("failed update leaked: %+v, %v", after, err)
	}
	// An agent may keep its own key across an update.
	after.DisplayName = "still mine"
	if _, err := s.Update(ctx, after, actor); err != nil {
		t.Fatalf("Update keeping own key: %v", err)
	}
}

func staleRevision(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := mustCreate(t, ctx, s, base(t, "stale-1"))
	a.DisplayName = "first"
	updated, err := s.Update(ctx, a, actor)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Revision != 2 || updated.DisplayName != "first" {
		t.Fatalf("updated = %+v", updated)
	}
	a.DisplayName = "second" // a still carries revision 1
	if _, err := s.Update(ctx, a, actor); !errors.Is(err, agentreg.ErrConflict) {
		t.Fatalf("stale Update = %v, want ErrConflict", err)
	}
	if _, err := s.SetStatus(ctx, a.ID, agentreg.StatusDisabled, 1, actor); !errors.Is(err, agentreg.ErrConflict) {
		t.Fatalf("stale SetStatus = %v, want ErrConflict", err)
	}
	got, _ := s.Get(ctx, a.ID)
	if got.DisplayName != "first" || got.Status != agentreg.StatusActive || got.Revision != 2 {
		t.Fatalf("a conflicting write changed the agent: %+v", got)
	}
}

func updateReplacesKeys(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := mustCreate(t, ctx, s, base(t, "rot-a"))
	old := a.Keys[0]
	a.Keys = []agentreg.Key{{JWK: Ed25519JWK(t, "rot-new")}}
	a, err := s.Update(ctx, a, actor)
	if err != nil {
		t.Fatalf("Update (rotate): %v", err)
	}
	if len(a.Keys) != 1 || a.Keys[0].JKT == old.JKT {
		t.Fatalf("keys not replaced: %+v", a.Keys)
	}
	// The released key can now belong to a different agent.
	b := base(t, "rot-b")
	b.Keys[0].JWK = old.JWK
	if _, err := s.Create(ctx, b, actor); err != nil {
		t.Fatalf("Create with the released key: %v", err)
	}
}

func disableKeepsRow(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := mustCreate(t, ctx, s, base(t, "dis-1"))
	d, err := s.SetStatus(ctx, a.ID, agentreg.StatusDisabled, a.Revision, "admin:other")
	if err != nil {
		t.Fatalf("SetStatus: %v", err)
	}
	if d.Status != agentreg.StatusDisabled || d.Revision != 2 || d.UpdatedBy != "admin:other" || d.CreatedBy != actor {
		t.Fatalf("disabled = %+v", d)
	}
	got, err := s.Get(ctx, a.ID)
	if err != nil || got.Status != agentreg.StatusDisabled || len(got.Keys) != 1 {
		t.Fatalf("Get after disable = %+v, %v", got, err)
	}
	list, err := s.List(ctx)
	if err != nil || !contains(list, a.ID) {
		t.Fatalf("List after disable lacks the agent: %v", err)
	}
	// A disabled agent's key stays bound: ids and keys are never recycled.
	b := base(t, "dis-2")
	b.Keys[0].JWK = a.Keys[0].JWK
	if _, err := s.Create(ctx, b, actor); !errors.Is(err, agentreg.ErrKeyInUse) {
		t.Fatalf("a disabled agent's key was reusable: %v", err)
	}
	// Enabling is a status change like any other, but needs groups.
	back, err := s.SetStatus(ctx, a.ID, agentreg.StatusActive, d.Revision, actor)
	if err != nil || back.Status != agentreg.StatusActive || back.Revision != 3 {
		t.Fatalf("re-enable = %+v, %v", back, err)
	}
	empty := base(t, "dis-3")
	empty.Status = agentreg.StatusDisabled
	empty.AllowedGroups = nil
	e := mustCreate(t, ctx, s, empty)
	if _, err := s.SetStatus(ctx, e.ID, agentreg.StatusActive, e.Revision, actor); !errors.Is(err, agentreg.ErrInvalid) {
		t.Fatalf("enabling an agent with no groups = %v, want ErrInvalid", err)
	}
	if _, err := s.SetStatus(ctx, a.ID, "paused", back.Revision, actor); !errors.Is(err, agentreg.ErrInvalid) {
		t.Fatalf("unknown status = %v, want ErrInvalid", err)
	}
}

func notFound(t *testing.T, ctx context.Context, s agentreg.Store) {
	if _, err := s.Get(ctx, "nf-missing"); !errors.Is(err, agentreg.ErrNotFound) {
		t.Fatalf("Get = %v", err)
	}
	a := base(t, "nf-missing")
	a.Revision = 1
	if _, err := s.Update(ctx, a, actor); !errors.Is(err, agentreg.ErrNotFound) {
		t.Fatalf("Update = %v", err)
	}
	if _, err := s.SetStatus(ctx, "nf-missing", agentreg.StatusDisabled, 1, actor); !errors.Is(err, agentreg.ErrNotFound) {
		t.Fatalf("SetStatus = %v", err)
	}
}

func resultsAreCopies(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := mustCreate(t, ctx, s, base(t, "copy-1"))
	a.AllowedGroups[0] = "tampered"
	a.Keys[0].JWK[0] = 'X'
	got, err := s.Get(ctx, "copy-1")
	if err != nil {
		t.Fatal(err)
	}
	got.AllowedGroups[0] = "tampered"
	got.Keys[0].KID = "tampered"
	again, _ := s.Get(ctx, "copy-1")
	if again.AllowedGroups[0] != "eng" || again.Keys[0].KID == "tampered" || again.Keys[0].JWK[0] != '{' {
		t.Fatalf("a caller's mutation reached the store: %+v", again)
	}
}

// concurrentWriters pins that the revision compare-and-swap holds under
// contention: of N writers holding the same revision exactly one wins.
func concurrentWriters(t *testing.T, ctx context.Context, s agentreg.Store) {
	const n = 8
	for name, write := range map[string]func(a agentreg.Agent) error{
		"SetStatus": func(a agentreg.Agent) error {
			_, err := s.SetStatus(ctx, a.ID, agentreg.StatusDisabled, a.Revision, actor)
			return err
		},
		"Update": func(a agentreg.Agent) error {
			a.DisplayName = "contended"
			_, err := s.Update(ctx, a, actor)
			return err
		},
	} {
		a := mustCreate(t, ctx, s, base(t, "race-"+strings.ToLower(name)))
		results := make(chan error, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results <- write(a)
			}()
		}
		wg.Wait()
		close(results)
		ok, conflict := 0, 0
		for err := range results {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, agentreg.ErrConflict):
				conflict++
			default:
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
		}
		if ok != 1 || conflict != n-1 {
			t.Fatalf("%s: ok=%d conflict=%d, want 1 and %d", name, ok, conflict, n-1)
		}
		if got, _ := s.Get(ctx, a.ID); got.Revision != 2 {
			t.Fatalf("%s: revision = %d, want 2", name, got.Revision)
		}
	}
}

func registryCap(t *testing.T, ctx context.Context, s agentreg.Store) {
	list, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(list); i < config.MaxRegisteredAgents-1; i++ {
		mustCreate(t, ctx, s, base(t, fmt.Sprintf("cap-%04d", i)))
	}
	// One slot left: of N parallel Creates exactly one gets it.
	const racers = 8
	errs := make(chan error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Create(ctx, base(t, fmt.Sprintf("cap-race-%d", i)), actor)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	won, full := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			won++
		case errors.Is(err, agentreg.ErrRegistryFull):
			full++
		default:
			t.Fatalf("parallel Create at the cap: %v", err)
		}
	}
	if won != 1 || full != racers-1 {
		t.Fatalf("parallel Creates at cap-1: %d succeeded, %d full; want 1 and %d", won, full, racers-1)
	}
	over := base(t, "cap-over")
	if _, err := s.Create(ctx, over, actor); !errors.Is(err, agentreg.ErrRegistryFull) {
		t.Fatalf("Create past the cap = %v, want ErrRegistryFull", err)
	}
	if _, err := s.Get(ctx, "cap-over"); !errors.Is(err, agentreg.ErrNotFound) {
		t.Fatalf("a refused Create left a row: %v", err)
	}
	all, _ := s.List(ctx)
	if len(all) != config.MaxRegisteredAgents {
		t.Fatalf("List has %d agents, want %d", len(all), config.MaxRegisteredAgents)
	}
	// The cap blocks new ids only; existing agents still update.
	first := all[0]
	first.DisplayName = "at the cap"
	if _, err := s.Update(ctx, first, actor); err != nil {
		t.Fatalf("Update at the cap: %v", err)
	}
}

func contains(list []agentreg.Agent, id string) bool {
	for _, a := range list {
		if a.ID == id {
			return true
		}
	}
	return false
}

// fp is a distinct 64-hex certificate thumbprint for tests.
func fp(n int) string {
	return fmt.Sprintf("%064x", n)
}

// certThumbprints: machine certificate thumbprints round-trip normalized, the
// trusted and revoked sets are disjoint, and a revocation is sticky: an update
// that omits it keeps it, and only an explicit re-trust clears it.
func certThumbprints(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := base(t, "cert-roundtrip")
	a.CertThumbprints = []string{strings.ToUpper(fp(0xa2)), fp(0xa1), fp(0xa1)}
	got := mustCreate(t, ctx, s, a)
	if want := []string{fp(0xa1), fp(0xa2)}; !slices.Equal(got.CertThumbprints, want) {
		t.Fatalf("CertThumbprints = %v, want %v", got.CertThumbprints, want)
	}
	if len(got.RevokedCertThumbprints) != 0 {
		t.Fatalf("RevokedCertThumbprints = %v, want none", got.RevokedCertThumbprints)
	}

	// Revoke a1: move it from trusted to revoked.
	got.CertThumbprints = []string{fp(0xa2)}
	got.RevokedCertThumbprints = []string{fp(0xa1)}
	got, err := s.Update(ctx, got, actor)
	if err != nil {
		t.Fatalf("Update (revoke): %v", err)
	}
	if !slices.Equal(got.RevokedCertThumbprints, []string{fp(0xa1)}) || !slices.Equal(got.CertThumbprints, []string{fp(0xa2)}) {
		t.Fatalf("after revoke: trusted %v revoked %v", got.CertThumbprints, got.RevokedCertThumbprints)
	}

	// A stale client that sends neither list cannot un-revoke or lose a1.
	got.CertThumbprints, got.RevokedCertThumbprints = []string{fp(0xa2)}, nil
	got, err = s.Update(ctx, got, actor)
	if err != nil {
		t.Fatalf("Update (omit revoked): %v", err)
	}
	if !slices.Equal(got.RevokedCertThumbprints, []string{fp(0xa1)}) {
		t.Fatalf("an update that omitted the revoked list lost it: %v", got.RevokedCertThumbprints)
	}

	// Removing a trusted thumbprint does not revoke it.
	got.CertThumbprints = nil
	got, err = s.Update(ctx, got, actor)
	if err != nil {
		t.Fatalf("Update (remove): %v", err)
	}
	if len(got.CertThumbprints) != 0 || !slices.Equal(got.RevokedCertThumbprints, []string{fp(0xa1)}) {
		t.Fatalf("after removing a2: trusted %v revoked %v", got.CertThumbprints, got.RevokedCertThumbprints)
	}

	// Listing a revoked thumbprint as trusted is an explicit re-trust.
	got.CertThumbprints, got.RevokedCertThumbprints = []string{fp(0xa1)}, nil
	got, err = s.Update(ctx, got, actor)
	if err != nil {
		t.Fatalf("Update (re-trust): %v", err)
	}
	if !slices.Equal(got.CertThumbprints, []string{fp(0xa1)}) || len(got.RevokedCertThumbprints) != 0 {
		t.Fatalf("after re-trust: trusted %v revoked %v", got.CertThumbprints, got.RevokedCertThumbprints)
	}

	// Both lists naming one thumbprint, and malformed values, are invalid.
	got.CertThumbprints, got.RevokedCertThumbprints = []string{fp(0xa3)}, []string{fp(0xa3)}
	if _, err := s.Update(ctx, got, actor); !errors.Is(err, agentreg.ErrInvalid) {
		t.Fatalf("Update (overlap) err = %v, want ErrInvalid", err)
	}
	got.CertThumbprints, got.RevokedCertThumbprints = []string{"not-hex"}, nil
	if _, err := s.Update(ctx, got, actor); !errors.Is(err, agentreg.ErrInvalid) {
		t.Fatalf("Update (malformed) err = %v, want ErrInvalid", err)
	}
}

// certInUse: a certificate, trusted or revoked, belongs to one agent.
func certInUse(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := base(t, "cert-owner")
	a.CertThumbprints, a.RevokedCertThumbprints = []string{fp(0xb1)}, []string{fp(0xb2)}
	mustCreate(t, ctx, s, a)
	for _, taken := range []string{fp(0xb1), fp(0xb2)} {
		other := base(t, "cert-thief-"+taken[len(taken)-2:])
		other.CertThumbprints = []string{taken}
		if _, err := s.Create(ctx, other, actor); !errors.Is(err, agentreg.ErrCertInUse) {
			t.Errorf("Create with a taken certificate: err = %v, want ErrCertInUse", err)
		}
	}
	// The failed create wrote nothing: the id is free.
	other := base(t, "cert-thief-b1")
	other.CertThumbprints = []string{fp(0xb3)}
	got := mustCreate(t, ctx, s, other)
	got.CertThumbprints = []string{fp(0xb1)}
	if _, err := s.Update(ctx, got, actor); !errors.Is(err, agentreg.ErrCertInUse) {
		t.Errorf("Update to a taken certificate: err = %v, want ErrCertInUse", err)
	}
}

// forgetRevokedCerts: the revoked list is capped and sticky, so the only way to
// shrink it is an explicit forget. An agent at the cap cannot revoke one more,
// can after forgetting one, and a forgotten thumbprint is free to bind again.
func forgetRevokedCerts(t *testing.T, ctx context.Context, s agentreg.Store) {
	a := base(t, "cert-forget")
	for i := 0; i < agentreg.MaxRevokedCerts; i++ {
		a.RevokedCertThumbprints = append(a.RevokedCertThumbprints, fp(0xc000+i))
	}
	got := mustCreate(t, ctx, s, a)
	if len(got.RevokedCertThumbprints) != agentreg.MaxRevokedCerts {
		t.Fatalf("revoked = %d, want the cap", len(got.RevokedCertThumbprints))
	}
	// A plain edit still works at the cap.
	got.DisplayName = "renamed"
	got, err := s.Update(ctx, got, actor)
	if err != nil {
		t.Fatalf("Update at the cap: %v", err)
	}
	// One more revocation does not fit.
	more := got
	more.RevokedCertThumbprints = []string{fp(0xd001)}
	if _, err := s.Update(ctx, more, actor); !errors.Is(err, agentreg.ErrInvalid) {
		t.Fatalf("Update over the cap: err = %v, want ErrInvalid", err)
	}
	// Forgetting one makes room, and removes it from the revoked list.
	more.ForgetRevokedCertThumbprints = []string{fp(0xc000)}
	got, err = s.Update(ctx, more, actor)
	if err != nil {
		t.Fatalf("Update after forgetting: %v", err)
	}
	if len(got.RevokedCertThumbprints) != agentreg.MaxRevokedCerts || slices.Contains(got.RevokedCertThumbprints, fp(0xc000)) || !slices.Contains(got.RevokedCertThumbprints, fp(0xd001)) {
		t.Fatalf("revoked after forgetting: %d entries, forgotten present %v, new present %v",
			len(got.RevokedCertThumbprints), slices.Contains(got.RevokedCertThumbprints, fp(0xc000)), slices.Contains(got.RevokedCertThumbprints, fp(0xd001)))
	}
	if len(got.ForgetRevokedCertThumbprints) != 0 {
		t.Error("the write-only forget list came back from the store")
	}
	// The forgotten thumbprint is free for another agent.
	other := base(t, "cert-forget-other")
	other.CertThumbprints = []string{fp(0xc000)}
	mustCreate(t, ctx, s, other)
	// Forgetting and revoking one thumbprint in one write is refused.
	bad := got
	bad.RevokedCertThumbprints = []string{fp(0xc001)}
	bad.ForgetRevokedCertThumbprints = []string{fp(0xc001)}
	if _, err := s.Update(ctx, bad, actor); !errors.Is(err, agentreg.ErrInvalid) {
		t.Fatalf("forget and revoke together: err = %v, want ErrInvalid", err)
	}
}
