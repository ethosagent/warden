package scenarios

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ethosagent/warden/test/harness"
)

// An unsigned control plane that is asked for a signed bundle (#789): with
// --bundles=off a worker that pinned keys sends the bundle Accept header and
// would stall on the legacy policy it rejects. The control plane raises one
// bundle_unsigned_requested Finding for the worker (a repeat pull adds none),
// flags it in the fleet view, and clears the flag when the worker pulls
// without the header again (its pins dropped). In-process only (keys capture
// the Findings).

func bundlesUnsignedAskOpts() []harness.Option {
	return []harness.Option{harness.WithVersionedPolicyStore(), harness.WithKeys()}
}

func bundleUnsignedAsk(t *testing.T, h *harness.H) {
	const worker = "pinned-worker"
	pull := func(accept string) {
		hdr := http.Header{"X-Warden-Proxy-Id": {worker}}
		if accept != "" {
			hdr.Set("Accept", accept)
		}
		if resp, err := h.CP().Send(http.MethodGet, "/policy", hdr, nil); err != nil || resp.Status != http.StatusOK {
			t.Fatalf("GET /policy = %+v, %v, want 200", resp, err)
		}
	}
	flagged := func() bool {
		ws, err := h.CP().Workers()
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range ws {
			if w.ProxyID == worker {
				return w.NoSignedBundles
			}
		}
		return false
	}

	pull(harness.BundleMediaType)
	pull(harness.BundleMediaType)
	got := h.KeyFindings("bundle_unsigned_requested")
	if len(got) != 1 || got[0].DedupKey != "bundle_unsigned_requested:"+worker {
		t.Fatalf("findings = %+v, want exactly one for %s", got, worker)
	}
	if strings.Contains(string(got[0].Evidence), "BEGIN") || !strings.Contains(string(got[0].Evidence), "bundles_mode=off") {
		t.Errorf("evidence = %q", got[0].Evidence)
	}
	if !flagged() {
		t.Error("the asking worker is not flagged noSignedBundles")
	}
	pull("")
	if flagged() {
		t.Error("the flag did not clear after the worker pulled without the bundle Accept header")
	}
}
