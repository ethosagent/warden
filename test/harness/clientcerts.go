package harness

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	"github.com/ethosagent/warden/internal/config"
)

// clientCertState is the per-machine client-certificate identity of a harness
// (WithClientCerts, #378): a machine CA the worker trusts, a listener CA that
// signs the worker's server certificate, and one leaf per machine.
type clientCertState struct {
	mode      string
	machines  []string
	machineCA *TestCA
	listener  *TestCA
	leaves    map[string]Leaf
	revoked   []string
	cfg       config.ClientCertConfig
}

// WithClientCerts turns the workers' CONNECT listeners into TLS listeners that
// identify machines by client certificate (proxy.clientCerts). mode is
// "attribute" or "require". Each machine gets a certificate from the machine CA
// whose DNS SAN <name>.machines.test maps to the agent <name>. revoked names
// machines whose certificate fingerprint is on the revoked list from boot.
// In-process only: the config is local to the worker.
func WithClientCerts(mode string, machines ...string) Option {
	return func(h *H) {
		h.certs = &clientCertState{mode: mode, machines: machines}
	}
}

// RevokeMachineCertAtBoot lists machine's certificate fingerprint as revoked
// from boot. Pass it after WithClientCerts.
func RevokeMachineCertAtBoot(machine string) Option {
	return func(h *H) {
		if h.certs != nil {
			h.certs.revoked = append(h.certs.revoked, machine)
		}
	}
}

func (h *H) setupClientCerts() {
	cs := h.certs
	if cs == nil || cs.machineCA != nil {
		return
	}
	cs.machineCA = NewTestCA(h.tb, "warden-harness-machine-ca")
	cs.listener = NewTestCA(h.tb, "warden-harness-listener-ca")
	cs.leaves = map[string]Leaf{}
	cfg := config.ClientCertConfig{Mode: cs.mode}
	dir := filepath.Join(h.root, "clientcerts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		h.tb.Fatalf("harness: client certs dir: %v", err)
	}
	srv := cs.listener.ServerCert("warden.test")
	keyDER, err := x509.MarshalPKCS8PrivateKey(srv.PrivateKey)
	if err != nil {
		h.tb.Fatalf("harness: listener key: %v", err)
	}
	cfg.ServerCert = filepath.Join(dir, "server.crt")
	cfg.ServerKey = filepath.Join(dir, "server.key")
	cfg.CABundle = filepath.Join(dir, "machine-ca.pem")
	var chain []byte
	for _, der := range srv.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	for path, b := range map[string][]byte{
		cfg.ServerCert: chain,
		cfg.ServerKey:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		cfg.CABundle:   cs.machineCA.CertPEM,
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			h.tb.Fatalf("harness: write %s: %v", path, err)
		}
	}
	for _, m := range cs.machines {
		leaf := cs.machineCA.Leaf(LeafSpec{CommonName: m, DNS: []string{m + ".machines.test"}})
		cs.leaves[m] = leaf
		cfg.Mappings = append(cfg.Mappings, config.ClientCertMapping{DNSSAN: m + ".machines.test", Agent: m})
	}
	for _, m := range cs.revoked {
		if l, ok := cs.leaves[m]; ok {
			cfg.Revoked = append(cfg.Revoked, fingerprintHex(l.Cert))
		}
	}
	cs.cfg = cfg
}

// clientCertConfig is the proxy.clientCerts block of the workers (zero when
// WithClientCerts was not given).
func (h *H) clientCertConfig() config.ClientCertConfig {
	h.setupClientCerts()
	if h.certs == nil {
		return config.ClientCertConfig{}
	}
	return h.certs.cfg
}

// MachineClient is an HTTP client for the machine's sidecar: it dials the worker
// over TLS presenting the machine's certificate, then CONNECTs through it. It
// trusts the worker's listener certificate and the worker's MITM CA.
func (h *H) MachineClient(machine string) *http.Client {
	h.tb.Helper()
	h.setupClientCerts()
	l, ok := h.certs.leaves[machine]
	if !ok {
		h.tb.Fatalf("harness: MachineClient: no machine %q", machine)
	}
	c := l.TLS()
	return h.certProxyClient(&c)
}

// NoCertClient is MachineClient without a client certificate.
func (h *H) NoCertClient() *http.Client {
	h.tb.Helper()
	h.setupClientCerts()
	return h.certProxyClient(nil)
}

// ForeignCertClient presents a certificate from a CA the worker does not trust.
func (h *H) ForeignCertClient() *http.Client {
	h.tb.Helper()
	h.setupClientCerts()
	l := NewTestCA(h.tb, "foreign-ca").Leaf(LeafSpec{DNS: []string{"x.machines.test"}})
	c := l.TLS()
	return h.certProxyClient(&c)
}

// UnmappedCertClient presents a valid certificate (from the machine CA) whose
// SAN maps to no agent.
func (h *H) UnmappedCertClient() *http.Client {
	h.tb.Helper()
	h.setupClientCerts()
	l := h.certs.machineCA.Leaf(LeafSpec{DNS: []string{"stranger.machines.test"}})
	c := l.TLS()
	return h.certProxyClient(&c)
}

func (h *H) certProxyClient(cert *tls.Certificate) *http.Client {
	if h.agentClients != nil {
		h.tb.Fatalf("harness: client-certificate clients need the in-process worker proxy")
	}
	pool := h.proxyCA.pool()
	pool.AddCert(h.certs.listener.Cert)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	base := &http.Transport{
		Proxy:             func(*http.Request) (*url.URL, error) { return url.Parse("https://" + h.ProxyAddr()) },
		TLSClientConfig:   cfg,
		DisableKeepAlives: true,
	}
	h.tb.Cleanup(base.CloseIdleConnections)
	return &http.Client{Timeout: defaultAgentTimeout, Transport: base}
}

func fingerprintHex(c *x509.Certificate) string {
	return hexSHA256(c.Raw)
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
