package harness

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

// legacyWireKeys are the policy wire keys a worker that predates group policy
// does not know: its decoder drops them like any unknown key.
var legacyWireKeys = []string{"scopedAllowlist", "scopedAllowPos", "legacyDenyCount"}

// WithLegacyWireWorkers makes the workers read the control plane's policy the
// way a worker without grouppolicy/v1 does: a TLS proxy between them and the
// control plane drops the keys that worker's decoder ignores (scopedAllowlist,
// scopedAllowPos, legacyDenyCount) from every JSON /policy body. What is left
// is exactly the wire an old worker applies, enforced by the real evaluator
// and judge (#618). The unsigned wire only. In-process only.
func WithLegacyWireWorkers() Option {
	return func(h *H) { h.legacyWire = &legacyWireProxy{} }
}

type legacyWireProxy struct{ addr string }

// legacyWireAddr starts the stripping proxy once and returns its address.
func (h *H) legacyWireAddr() string {
	lp := h.legacyWire
	if lp.addr != "" {
		return lp.addr
	}
	cert, err := h.proxyCA.leaf("127.0.0.1")
	if err != nil {
		h.tb.Fatalf("harness: legacy-wire proxy cert: %v", err)
	}
	target, _ := url.Parse("https://" + h.ControlPlaneAddr())
	rp := &httputil.ReverseProxy{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: h.proxyCA.pool(), MinVersion: tls.VersionTLS12}},
		Rewrite:   func(r *httputil.ProxyRequest) { r.SetURL(target) },
	}
	rp.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") ||
			!strings.HasPrefix(resp.Request.URL.Path, "/policy") {
			return nil
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err == nil {
			for _, k := range legacyWireKeys {
				delete(m, k)
			}
			raw, _ = json.Marshal(m)
		}
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		resp.ContentLength = int64(len(raw))
		resp.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		return nil
	}
	srv := httptest.NewUnstartedServer(rp)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	h.tb.Cleanup(srv.Close)
	lp.addr = strings.TrimPrefix(srv.URL, "https://")
	return lp.addr
}
