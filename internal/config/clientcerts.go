package config

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ethosagent/warden/internal/agentid"
)

// Per-machine client-certificate identity at the CONNECT listener (#378). This
// block is LOCAL-ONLY, like the rest of `proxy:`: it names key files and trust
// roots, so it never travels to a worker over the control-plane wire.

// Values of proxy.clientCerts.mode.
const (
	// ClientCertsOff requests no certificates: the listener stays plain TCP,
	// byte-identical to before. It is the default.
	ClientCertsOff = "off"
	// ClientCertsAttribute serves the listener over TLS, accepts a client
	// certificate when one is presented and attributes the connection to the
	// agent it maps to. Nothing is refused for lacking one.
	ClientCertsAttribute = "attribute"
	// ClientCertsRequire serves the listener over TLS and closes a connection
	// without a valid, mapped, enabled-agent certificate before any policy
	// decision or dial.
	ClientCertsRequire = "require"

	// MaxClientCertMappings and MaxClientCertRevoked bound the tables a worker
	// builds at boot.
	MaxClientCertMappings = 1024
	MaxClientCertRevoked  = 4096
)

// ClientCertMapping maps one verified certificate to an agent. Exactly one
// selector is set: Fingerprint (SHA-256 of the DER certificate, 64 hex
// characters), URISAN (a URI SAN such as a SPIFFE ID, matched exactly) or
// DNSSAN (a DNS SAN, matched case-insensitively and exactly, no wildcards).
type ClientCertMapping struct {
	Fingerprint string
	URISAN      string
	DNSSAN      string
	Agent       string
}

// ClientCertConfig is the parsed proxy.clientCerts block. The zero value is
// mode off.
type ClientCertConfig struct {
	Mode string
	// ServerCert and ServerKey are the PEM files of the certificate the
	// listener presents to machines. CABundle is the PEM bundle of the CAs a
	// client certificate must chain to (a corporate CA, Vault PKI, SPIRE).
	ServerCert string
	ServerKey  string
	CABundle   string
	Mappings   []ClientCertMapping
	// Revoked is a list of certificate fingerprints refused even though they
	// chain to the bundle (lower-case hex).
	Revoked []string
	// Agents lists the agents besides the worker's own that this worker serves
	// for certificates: a certificate the registry maps to another agent, and a
	// token bound to such a certificate, is honoured only when that agent is
	// listed here (or is mapped by a local mapping, or is the worker's own).
	// Anything else is refused, because the worker's own policy and identity
	// mode would otherwise be applied to an agent it was never set up to serve.
	Agents []string
}

// Enabled reports whether the listener requests client certificates at all.
func (c ClientCertConfig) Enabled() bool {
	return c.Mode == ClientCertsAttribute || c.Mode == ClientCertsRequire
}

type rawClientCerts struct {
	Mode       string `yaml:"mode"`
	ServerCert string `yaml:"serverCert"`
	ServerKey  string `yaml:"serverKey"`
	CABundle   string `yaml:"caBundle"`
	Mappings   []struct {
		Fingerprint string `yaml:"fingerprint"`
		URISAN      string `yaml:"uriSan"`
		DNSSAN      string `yaml:"dnsSan"`
		Agent       string `yaml:"agent"`
	} `yaml:"mappings"`
	Revoked []string `yaml:"revoked"`
	Agents  []string `yaml:"agents"`
}

func parseClientCerts(raw *rawClientCerts) ClientCertConfig {
	if raw == nil {
		return ClientCertConfig{}
	}
	c := ClientCertConfig{
		Mode:       strings.ToLower(strings.TrimSpace(raw.Mode)),
		ServerCert: strings.TrimSpace(raw.ServerCert),
		ServerKey:  strings.TrimSpace(raw.ServerKey),
		CABundle:   strings.TrimSpace(raw.CABundle),
	}
	for _, m := range raw.Mappings {
		c.Mappings = append(c.Mappings, ClientCertMapping{
			Fingerprint: strings.ToLower(strings.TrimSpace(m.Fingerprint)),
			URISAN:      strings.TrimSpace(m.URISAN),
			DNSSAN:      strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m.DNSSAN), ".")),
			Agent:       strings.TrimSpace(m.Agent),
		})
	}
	for _, r := range raw.Revoked {
		c.Revoked = append(c.Revoked, strings.ToLower(strings.TrimSpace(r)))
	}
	for _, a := range raw.Agents {
		c.Agents = append(c.Agents, strings.TrimSpace(a))
	}
	return c
}

// validFingerprint reports whether s is a lower-case hex SHA-256.
func validFingerprint(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && s == strings.ToLower(s)
}

// ValidateClientCerts checks proxy.clientCerts: the mode is off, attribute or
// require; an enabled block names the server certificate, its key and the CA
// bundle and runs where a CONNECT listener exists; each mapping has exactly
// one selector, a valid agent id listed under agents: (and not disabled in the
// registry), and no selector repeats; revoked entries are fingerprints. Errors
// name an index and a key, never a fingerprint or file content.
func ValidateClientCerts(p Policy) error {
	c := p.Proxy.ClientCerts
	switch c.Mode {
	case "", ClientCertsOff:
		if len(c.Mappings) > 0 || len(c.Revoked) > 0 || len(c.Agents) > 0 || c.ServerCert != "" || c.ServerKey != "" || c.CABundle != "" {
			return fmt.Errorf("config: proxy.clientCerts is set but its mode is off; set mode to attribute or require, or remove the block")
		}
		return nil
	case ClientCertsAttribute, ClientCertsRequire:
	default:
		return fmt.Errorf("config: proxy.clientCerts.mode %q is invalid; must be one of: off, attribute, require", c.Mode)
	}
	if p.Proxy.Mode == ProxyModeTransparent {
		return fmt.Errorf("config: proxy.clientCerts needs the CONNECT listener; set proxy.mode to forward or both")
	}
	if c.ServerCert == "" || c.ServerKey == "" {
		return fmt.Errorf("config: proxy.clientCerts.serverCert and serverKey are required (the listener speaks TLS to machines)")
	}
	if c.CABundle == "" {
		return fmt.Errorf("config: proxy.clientCerts.caBundle is required")
	}
	if len(c.Mappings) > MaxClientCertMappings {
		return fmt.Errorf("config: proxy.clientCerts.mappings: %d entries exceeds the limit of %d", len(c.Mappings), MaxClientCertMappings)
	}
	if len(c.Revoked) > MaxClientCertRevoked {
		return fmt.Errorf("config: proxy.clientCerts.revoked: %d entries exceeds the limit of %d", len(c.Revoked), MaxClientCertRevoked)
	}
	known := make(map[string]struct{}, len(p.Agents))
	for _, a := range p.Agents {
		known[a.ID] = struct{}{}
	}
	disabled := make(map[string]struct{})
	for _, a := range p.RegisteredAgents {
		if a.Status == RegisteredAgentDisabled {
			disabled[a.ID] = struct{}{}
		}
	}
	seen := make(map[string]struct{}, len(c.Mappings))
	for i, m := range c.Mappings {
		n := 0
		for _, s := range []string{m.Fingerprint, m.URISAN, m.DNSSAN} {
			if s != "" {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("config: proxy.clientCerts.mappings[%d]: set exactly one of fingerprint, uriSan, dnsSan", i)
		}
		var key string
		switch {
		case m.Fingerprint != "":
			if !validFingerprint(m.Fingerprint) {
				return fmt.Errorf("config: proxy.clientCerts.mappings[%d].fingerprint must be 64 hex characters (SHA-256 of the DER certificate)", i)
			}
			key = "fp:" + m.Fingerprint
		case m.URISAN != "":
			if !strings.Contains(m.URISAN, ":") || strings.ContainsAny(m.URISAN, " \t\r\n*") {
				return fmt.Errorf("config: proxy.clientCerts.mappings[%d].uriSan must be an exact URI (for example spiffe://domain/path)", i)
			}
			key = "uri:" + m.URISAN
		default:
			if strings.ContainsAny(m.DNSSAN, " \t\r\n*") {
				return fmt.Errorf("config: proxy.clientCerts.mappings[%d].dnsSan must be an exact DNS name (no wildcards)", i)
			}
			key = "dns:" + m.DNSSAN
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("config: proxy.clientCerts.mappings[%d] repeats an earlier selector", i)
		}
		seen[key] = struct{}{}
		if err := agentid.ValidID(m.Agent); err != nil {
			return fmt.Errorf("config: proxy.clientCerts.mappings[%d].agent is not a valid agent id", i)
		}
		if _, ok := disabled[m.Agent]; ok {
			return fmt.Errorf("config: proxy.clientCerts.mappings[%d].agent %q is disabled in the agent registry", i, m.Agent)
		}
		if _, ok := known[m.Agent]; !ok {
			return fmt.Errorf("config: proxy.clientCerts.mappings[%d].agent %q is not listed under agents: (add an agents entry with that id)", i, m.Agent)
		}
	}
	if len(c.Agents) > MaxClientCertMappings {
		return fmt.Errorf("config: proxy.clientCerts.agents: %d entries exceeds the limit of %d", len(c.Agents), MaxClientCertMappings)
	}
	for i, a := range c.Agents {
		if err := agentid.ValidID(a); err != nil {
			return fmt.Errorf("config: proxy.clientCerts.agents[%d] is not a valid agent id", i)
		}
	}
	for i, r := range c.Revoked {
		if !validFingerprint(r) {
			return fmt.Errorf("config: proxy.clientCerts.revoked[%d] must be 64 hex characters (SHA-256 of the DER certificate)", i)
		}
	}
	return nil
}
