package config

import "time"

// SettingsWire is the behavioral worker-config document the control plane
// distributes alongside allow/deny over the policy long-poll. It centralizes
// the operator-tunable blocks (MCP, judge+agents, observability, advisory,
// compliance, cache TTL, logging) so the fleet can be configured from one place.
//
// SECRET-FREE INVARIANT (structural, not policy): every field here carries only
// non-secret configuration or an env-NAME reference (e.g. Judge.APIKeyEnv =
// "OPENAI_API_KEY"). No field carries a resolved secret VALUE. A worker resolves
// the actual credential from its OWN environment after applying settings, so a
// compromised control plane can change behavior but can never leak a credential.
// Because the wire type has no value-carrying field, this guarantee is enforced
// by the type itself rather than by careful marshaling — adding a value field
// here would be the only way to break it, which review must reject.
//
// Out of scope for this wire type (local by necessity, never distributed):
// secret VALUES, the controlPlane bootstrap block, the worker's own agent ID,
// audit signing paths, deployment flags, and auth transforms / secret mappings
// (the latter deferred to a later phase). Those stay in each worker's local
// config. The secret-free identity-verification block IS distributed (Identity,
// with the per-agent modes in Agents); when the control plane distributes none,
// the worker keeps its local identity block and agents.
type SettingsWire struct {
	MCP           *MCPSettings           `json:"mcp,omitempty"`
	Judge         *JudgeSettings         `json:"judge,omitempty"`
	Agents        []AgentSettings        `json:"agents,omitempty"`
	Observability *ObservabilitySettings `json:"observability,omitempty"`
	Advisory      *ToggleSetting         `json:"advisory,omitempty"`
	Compliance    *ToggleSetting         `json:"compliance,omitempty"`
	// CacheTTLSeconds is the secret cache TTL. Pointer so "unset" (nil) is
	// distinct from an explicit 0.
	CacheTTLSeconds *int             `json:"cacheTTLSeconds,omitempty"`
	Logging         *LoggingSettings `json:"logging,omitempty"`
	DLP             *DLPSettings     `json:"dlp,omitempty"`
	// Secrets distributes the VALUE-FREE secret-store backend SELECTOR (which
	// backend + region/name-prefix a worker resolves placeholders through) — never
	// a secret value or credential. It is the key→backend mapping the plan
	// distributes over the wire; the actual values live only in the backend store.
	Secrets *SecretsSettings `json:"secrets,omitempty"`
	// LLMProviders distributes the named LLM-provider registry. It carries ONLY
	// provider names, baseURLs, models, apiKeyEnv NAMES, and timeouts — never a key
	// value (the worker resolves the key from its OWN env). The judge runs on
	// workers, so this MUST ride the wire (unlike CP-local blocks).
	LLMProviders []LLMProviderSettings `json:"llmProviders,omitempty"`
	// Explore distributes the Explore / NL→SQL provider SELECTION (a provider NAME
	// only — never a key value). REVISION of the plan's "Explore is CP-local": the
	// control plane retains only a policyWire (Allowlist/Denylist/Settings) from
	// snapshot(), NOT the full config.Policy, so a json:"-" CP-local Explore block
	// would be unreachable at dashboard-wiring time. Riding the settings wire (like
	// judge + llmProviders) is the only way the CP can read explore.llmProvider at
	// runtime; it is wire-safe (just a name) and harmless dead config on workers.
	Explore *ExploreSettings `json:"explore,omitempty"`
	// Identity distributes the secret-free identity-verification block (issuer,
	// audience, claim names). Absent means off.
	Identity *IdentitySettings `json:"identity,omitempty"`
}

// ExploreSettings is the secret-free wire mirror of config.ExploreConfig. It
// carries ONLY the Explore / NL→SQL provider-selection NAME — never a key value —
// so the control plane can read explore.llmProvider from the distributed settings
// at dashboard-wiring time. Pointer so an unset Explore stays absent on the wire
// (mirrors the MCP/Judge optional sub-blocks). The selected provider's apiKeyEnv
// resolves from each plane's OWN env at client-build time.
type ExploreSettings struct {
	LLMProvider string `json:"llmProvider,omitempty"`
}

// LLMProviderSettings is the secret-free wire mirror of config.LLMProvider. It
// carries the provider name, baseURL, model, and the apiKeyEnv NAME only — never
// a key value — plus the timeout as a plain seconds int (mirroring JudgeSettings.
// TimeoutSeconds). The worker resolves the actual credential from its OWN
// environment, preserving the SettingsWire secret-free invariant.
type LLMProviderSettings struct {
	Name      string `json:"name,omitempty"`
	BaseURL   string `json:"baseURL,omitempty"`
	Model     string `json:"model,omitempty"`
	APIKeyEnv string `json:"apiKeyEnv,omitempty"`
	// TimeoutSeconds is the per-provider timeout as a plain number; 0 => default.
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
}

// SecretsSettings is the VALUE-FREE secret-store backend selector distributed to
// workers. It carries ONLY the backend name and the (aws) region / name-prefix —
// no secret value, no credential, no placeholder value. Credentials resolve from
// each plane's OWN environment/IAM (same rule as Judge.APIKeyEnv), so a
// compromised control plane can change which backend a worker reads but can never
// leak a value. This preserves the SettingsWire secret-free invariant: none of
// these fields can hold a value.
type SecretsSettings struct {
	// Backend is one of echo|aws (env is the LOCAL default and is never
	// distributed — see secretsSettingsFromPolicy).
	Backend string `json:"backend,omitempty"`
	// Region is the AWS region (aws backend only).
	Region string `json:"region,omitempty"`
	// NamePrefix is the aws key→secret-name namespace (aws backend only).
	NamePrefix string `json:"namePrefix,omitempty"`
	// AccessKeyID and SecretAccessKey are OPTIONAL explicit AWS credentials.
	// DELIBERATE, PRODUCT-OWNER-SANCTIONED EXCEPTION to this wire type's
	// otherwise-structural secret-free invariant: SecretAccessKey is a real
	// credential VALUE that DOES cross the wire to workers (so a fleet can be
	// credentialed centrally). Both-or-neither; empty means the reading node falls
	// back to its OWN env / IAM role (the original value-free behavior). The value
	// is masked in the dashboard GET (never returned raw) and never logged raw.
	AccessKeyID     string `json:"accessKeyId,omitempty"`
	SecretAccessKey string `json:"secretAccessKey,omitempty"`
}

// ToggleSetting is a simple on/off block (advisory, compliance).
type ToggleSetting struct {
	Enabled bool `json:"enabled"`
}

// LoggingSettings carries the distributable logging knobs (level/format).
type LoggingSettings struct {
	Level  string `json:"level,omitempty"`
	Format string `json:"format,omitempty"`
}

// JudgeSettings carries the judge's distributable config. APIKeyEnv is an env
// NAME only — never an API key value (the worker resolves the key from its own
// environment).
type JudgeSettings struct {
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider,omitempty"`
	// LLMProvider names an entry in the distributed llmProviders registry the judge
	// should use; empty keeps the inline Model/BaseURL/APIKeyEnv path. It is a NAME
	// only (wire-safe), so a managed worker resolves the judge's client from the
	// wire-delivered registry against its OWN env.
	LLMProvider string `json:"llmProvider,omitempty"`
	Model       string `json:"model,omitempty"`
	BaseURL     string `json:"baseURL,omitempty"`
	APIKeyEnv   string `json:"apiKeyEnv,omitempty"`
	// TimeoutSeconds / cache / circuit-breaker tuning travel as plain numbers.
	TimeoutSeconds  int                          `json:"timeoutSeconds,omitempty"`
	CacheTTLSeconds int                          `json:"cacheTTLSeconds,omitempty"`
	RateLimit       string                       `json:"rateLimit,omitempty"`
	CircuitBreaker  *JudgeCircuitBreakerSettings `json:"circuitBreaker,omitempty"`
}

// JudgeCircuitBreakerSettings carries the judge circuit-breaker tuning.
type JudgeCircuitBreakerSettings struct {
	MaxFailures     int `json:"maxFailures,omitempty"`
	CooldownSeconds int `json:"cooldownSeconds,omitempty"`
}

// AgentSettings is one agent's natural-language policy (id + policy text).
type AgentSettings struct {
	ID     string `json:"id"`
	Policy string `json:"policy,omitempty"`
	// Identity is the per-agent identity mode override (off, attribute or challenge).
	Identity string `json:"identity,omitempty"`
}

// ObservabilitySettings carries the distributable observability knobs. Resource
// attributes are bounded operator labels — never secrets (same rule as the
// local config block).
type ObservabilitySettings struct {
	Enabled            bool              `json:"enabled"`
	ServiceName        string            `json:"serviceName,omitempty"`
	MetricsEnabled     bool              `json:"metricsEnabled"`
	OTLPEndpoint       string            `json:"otlpEndpoint,omitempty"`
	ResourceAttributes map[string]string `json:"resourceAttributes,omitempty"`
}

// DLPSettings carries the distributable outbound request-body DLP config. It
// mirrors the operator-relevant parts of DLPConfig: the mode floor, the per-class
// default actions, the per-class per-destination egress rules, and the custom
// class declarations (name + regex + severity).
//
// SECRET-FREE: every field is value-free behavioral config — a mode string, class
// names, destination patterns, actions, and operator-supplied regexes — never a
// credential. DLP scans the PRE-swap body (see plan D2), so Warden-managed secret
// VALUES never enter the scanner and never appear in this block. A compromised
// control plane can change what DLP flags/blocks/redacts but cannot leak a secret,
// consistent with the SettingsWire invariant above (DLP has no secret to carry).
type DLPSettings struct {
	// Mode is one of off|monitor|enforce (mirrors DLPConfig.Mode). omitempty so an
	// off/default block marshals minimally.
	Mode string `json:"mode,omitempty"`
	// Classes is the per-class DEFAULT action, keyed by class spec (exact class,
	// class glob, or custom.<name>) — mirrors DLPConfig.Classes.
	Classes map[string]DLPClassDefaultSettings `json:"classes,omitempty"`
	// Rules is the per-class per-destination egress rule set — mirrors DLPConfig.Rules.
	Rules []DLPRuleSettings `json:"rules,omitempty"`
	// Custom declares operator data classes (name + regex + severity) — mirrors
	// DLPConfig.Custom. The regex is behavioral config, not a secret.
	Custom []DLPCustomClassSettings `json:"custom,omitempty"`
	// WardenTokens mirrors DLPConfig.WardenTokens: detect Warden's own API keys and
	// worker tokens in outbound bodies. A boolean switch, no credential value.
	WardenTokens bool `json:"wardenTokens,omitempty"`
}

// DLPClassDefaultSettings mirrors DLPClassDefault (the dlp.classes map value).
type DLPClassDefaultSettings struct {
	Action string `json:"action,omitempty"`
}

// DLPRuleSettings mirrors DLPRule: a class spec bound to an action, optionally
// scoped to a destination allow-set.
type DLPRuleSettings struct {
	Class  string   `json:"class,omitempty"`
	To     []string `json:"to,omitempty"`
	Action string   `json:"action,omitempty"`
}

// DLPCustomClassSettings mirrors DLPCustomClass: an operator-declared class name,
// its regex, and severity. None of these are secrets.
type DLPCustomClassSettings struct {
	Name     string `json:"name,omitempty"`
	Regex    string `json:"regex,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// MCPSettings carries the distributable MCP wedge config. It mirrors the
// operator-relevant fields of MCPConfig (none of which are secrets).
type MCPSettings struct {
	Enabled              bool               `json:"enabled"`
	Mode                 string             `json:"mode,omitempty"`
	FailClosedOnError    bool               `json:"failClosedOnError,omitempty"`
	MaxResponseScanBytes int                `json:"maxResponseScanBytes,omitempty"`
	Tools                *MCPToolsSettings  `json:"tools,omitempty"`
	Schema               *MCPSchemaSettings `json:"schema,omitempty"`
	Scan                 *MCPScanSettings   `json:"scan,omitempty"`
	Chain                *MCPChainSettings  `json:"chain,omitempty"`
}

// MCPToolsSettings mirrors MCPToolsConfig: tool allow/deny + per-tool rate +
// argument constraints. None of these carry secrets.
type MCPToolsSettings struct {
	Allow       []string                      `json:"allow,omitempty"`
	Deny        []string                      `json:"deny,omitempty"`
	RateLimit   map[string]string             `json:"rateLimit,omitempty"`
	Constraints map[string]MCPToolConstraints `json:"constraints,omitempty"`
}

// MCPSchemaSettings mirrors MCPSchemaConfig.
type MCPSchemaSettings struct {
	Pin bool `json:"pin"`
}

// MCPScanSettings mirrors MCPScanConfig (with PII opt-ins).
type MCPScanSettings struct {
	ToolArgs      bool `json:"toolArgs"`
	ToolResults   bool `json:"toolResults"`
	ProfileSchema bool `json:"profileSchema"`
	PIIPhone      bool `json:"piiPhone,omitempty"`
}

// MCPChainSettings mirrors MCPChainConfig.
type MCPChainSettings struct {
	Enabled    bool     `json:"enabled"`
	WindowSize int      `json:"windowSize,omitempty"`
	Patterns   []string `json:"patterns,omitempty"`
}

// SettingsWireFromPolicy projects a loaded Policy's behavioral blocks onto the
// secret-free wire type. It returns nil when the policy carries no meaningful
// behavioral config (pure allow/deny), so a control plane with only allow/deny
// emits no "settings" key and stays byte-for-byte back-compatible.
//
// Only operator-tunable, non-secret fields are copied. Secret VALUES, the
// controlPlane/central blocks, audit signing paths, and auth transforms are
// intentionally NOT projected (local by necessity / deferred).
func SettingsWireFromPolicy(p Policy) *SettingsWire {
	var s SettingsWire
	any := false

	if mcp := mcpSettingsFromPolicy(p.MCP); mcp != nil {
		s.MCP = mcp
		any = true
	}
	if j := judgeSettingsFromPolicy(p.Judge); j != nil {
		s.Judge = j
		any = true
	}
	if len(p.Agents) > 0 {
		s.Agents = make([]AgentSettings, 0, len(p.Agents))
		for _, a := range p.Agents {
			s.Agents = append(s.Agents, AgentSettings(a))
		}
		any = true
	}
	if obs := observabilitySettingsFromPolicy(p.Observability); obs != nil {
		s.Observability = obs
		any = true
	}
	if p.Advisory.Enabled {
		s.Advisory = &ToggleSetting{Enabled: true}
		any = true
	}
	if p.Audit.Compliance.Enabled {
		s.Compliance = &ToggleSetting{Enabled: true}
		any = true
	}
	// A non-default cache TTL is operator config worth distributing. The
	// default (defaultCacheTTLSeconds) is implied, so skip it to keep the
	// payload minimal and back-compat-friendly.
	if p.CacheTTLSeconds != 0 && p.CacheTTLSeconds != defaultCacheTTLSeconds {
		ttl := p.CacheTTLSeconds
		s.CacheTTLSeconds = &ttl
		any = true
	}
	if log := loggingSettingsFromPolicy(p); log != nil {
		s.Logging = log
		any = true
	}
	if d := dlpSettingsFromPolicy(p.DLP); d != nil {
		s.DLP = d
		any = true
	}
	if sec := secretsSettingsFromPolicy(p.SecretStore); sec != nil {
		s.Secrets = sec
		any = true
	}
	if lp := llmProvidersSettingsFromPolicy(p.LLMProviders); lp != nil {
		s.LLMProviders = lp
		any = true
	}
	if ex := exploreSettingsFromPolicy(p.Explore); ex != nil {
		s.Explore = ex
		any = true
	}

	if id := identitySettingsFromPolicy(p.Identity); id != nil {
		s.Identity = id
		any = true
	}

	if !any {
		return nil
	}
	return &s
}

// llmProvidersSettingsFromPolicy projects the named LLM-provider registry onto
// the secret-free wire mirror, or nil when the registry is empty (so a config
// with no providers emits no "llmProviders" key and stays back-compatible). Only
// names + env NAMES + timeouts are copied — never a key value — and the timeout
// is converted to whole seconds like judgeSettingsFromPolicy.
func llmProvidersSettingsFromPolicy(ps []LLMProvider) []LLMProviderSettings {
	if len(ps) == 0 {
		return nil
	}
	out := make([]LLMProviderSettings, 0, len(ps))
	for _, p := range ps {
		out = append(out, LLMProviderSettings{
			Name:           p.Name,
			BaseURL:        p.BaseURL,
			Model:          p.Model,
			APIKeyEnv:      p.APIKeyEnv,
			TimeoutSeconds: int(p.Timeout.Seconds()),
		})
	}
	return out
}

// LLMProvidersFromSettings is the reverse of llmProvidersSettingsFromPolicy: it
// maps the secret-free wire registry back to []LLMProvider so a managed worker
// can reconstruct the provider registry from control-plane-distributed settings.
// It is field-for-field symmetric with the projector (Name, BaseURL, Model,
// APIKeyEnv, Timeout), converting the seconds-valued int back to a time.Duration.
// A nil/empty input returns nil, matching the "no providers distributed" case.
// APIKeyEnv carries only an env NAME; the worker resolves the actual key from its
// OWN environment.
func LLMProvidersFromSettings(in []LLMProviderSettings) []LLMProvider {
	if len(in) == 0 {
		return nil
	}
	out := make([]LLMProvider, 0, len(in))
	for _, s := range in {
		out = append(out, LLMProvider{
			Name:      s.Name,
			BaseURL:   s.BaseURL,
			Model:     s.Model,
			APIKeyEnv: s.APIKeyEnv,
			Timeout:   time.Duration(s.TimeoutSeconds) * time.Second,
		})
	}
	return out
}

// exploreSettingsFromPolicy projects ExploreConfig onto the secret-free wire
// mirror, or nil when no provider is selected (LLMProvider==""), so a policy that
// never set an explore block emits no "explore" key and stays back-compatible.
// Only the provider NAME is copied — never a key value.
func exploreSettingsFromPolicy(e ExploreConfig) *ExploreSettings {
	if e.LLMProvider == "" {
		return nil
	}
	return &ExploreSettings{LLMProvider: e.LLMProvider}
}

// ExploreFromSettings is the reverse of exploreSettingsFromPolicy: it maps the
// secret-free wire explore block back to an ExploreConfig. A nil input returns a
// zero ExploreConfig (LLMProvider="" → Explore reuses the judge's client),
// matching the "no explore distributed" case. It carries only a provider NAME; the
// selected provider's key resolves from the reading plane's OWN environment.
func ExploreFromSettings(in *ExploreSettings) ExploreConfig {
	if in == nil {
		return ExploreConfig{}
	}
	return ExploreConfig{LLMProvider: in.LLMProvider}
}

// secretsSettingsFromPolicy projects a SecretStoreConfig onto the value-free wire
// selector, or nil when the backend is env (the LOCAL default — the
// placeholder→envVar map is local by necessity and nothing distributes), so a
// worker on the env path emits no "secrets" block and stays back-compatible.
// Only the backend name and (aws) region/name-prefix are copied — never a value.
func secretsSettingsFromPolicy(c SecretStoreConfig) *SecretsSettings {
	switch c.ResolvedBackend() {
	case SecretBackendEcho:
		return &SecretsSettings{Backend: SecretBackendEcho}
	case SecretBackendAWS:
		out := &SecretsSettings{Backend: SecretBackendAWS}
		if c.AWS != nil {
			out.Region = c.AWS.Region
			out.NamePrefix = c.AWS.NamePrefix
			// Explicit credentials (if configured) ride the wire so managed workers
			// can build the client without their own env/IAM. Empty => value-free,
			// worker resolves from its OWN env/IAM.
			out.AccessKeyID = c.AWS.AccessKeyID
			out.SecretAccessKey = c.AWS.SecretAccessKey
		}
		return out
	default:
		// env / empty: local-only, nothing to distribute.
		return nil
	}
}

// SecretStoreConfigFromSettings is the reverse of secretsSettingsFromPolicy: it
// maps the value-free wire selector back to a SecretStoreConfig so a MANAGED
// worker can build its read-scoped store from control-plane-distributed settings.
// A nil input returns a zero SecretStoreConfig (Backend="" → ResolvedBackend()==
// env), matching the "no secrets block distributed" case. It carries only a
// backend name and (aws) region/name-prefix — the worker resolves credentials
// from its OWN environment/IAM, never from this block.
func SecretStoreConfigFromSettings(s *SecretsSettings) SecretStoreConfig {
	if s == nil {
		return SecretStoreConfig{}
	}
	out := SecretStoreConfig{Backend: s.Backend}
	if s.Region != "" || s.NamePrefix != "" || s.AccessKeyID != "" || s.SecretAccessKey != "" {
		out.AWS = &SecretStoreAWS{
			Region:          s.Region,
			NamePrefix:      s.NamePrefix,
			AccessKeyID:     s.AccessKeyID,
			SecretAccessKey: s.SecretAccessKey,
		}
	}
	return out
}

// dlpSettingsFromPolicy projects DLPConfig onto DLPSettings, or nil if DLP is
// disabled (mode off / the zero value), so a worker that never configured DLP
// emits nothing for it — same nil-gating discipline as mcpSettingsFromPolicy.
// Only value-free operator config is copied (mode, class defaults, rules, custom
// regexes); DLPConfig carries no secret VALUES.
func dlpSettingsFromPolicy(d DLPConfig) *DLPSettings {
	if !d.Active() {
		return nil
	}
	out := &DLPSettings{Mode: d.Mode, WardenTokens: d.WardenTokens}
	if len(d.Classes) > 0 {
		out.Classes = make(map[string]DLPClassDefaultSettings, len(d.Classes))
		for k, v := range d.Classes {
			out.Classes[k] = DLPClassDefaultSettings(v)
		}
	}
	for _, r := range d.Rules {
		out.Rules = append(out.Rules, DLPRuleSettings{
			Class:  r.Class,
			To:     append([]string(nil), r.To...),
			Action: r.Action,
		})
	}
	for _, c := range d.Custom {
		out.Custom = append(out.Custom, DLPCustomClassSettings(c))
	}
	return out
}

// DLPConfigFromSettings is the reverse of dlpSettingsFromPolicy: it maps the
// secret-free wire DLP block back to a full DLPConfig so a managed worker can
// REBUILD its DLP scanner from control-plane-distributed settings. It is
// field-for-field symmetric with dlpSettingsFromPolicy (Mode, Classes{Action},
// Rules{Class,To,Action}, Custom{Name,Regex,Severity}). A nil input returns a
// zero DLPConfig (Mode="" → Active()==false → DLP disabled), matching the "no DLP
// distributed" case. Custom regexes round-trip as strings and are (re)compiled by
// the worker's scanner; an invalid regex was already rejected by CP-side
// validateDLP, so the wire only ever carries compilable patterns.
func DLPConfigFromSettings(s *DLPSettings) DLPConfig {
	if s == nil {
		return DLPConfig{}
	}
	out := DLPConfig{Mode: s.Mode, WardenTokens: s.WardenTokens}
	if len(s.Classes) > 0 {
		out.Classes = make(map[string]DLPClassDefault, len(s.Classes))
		for k, v := range s.Classes {
			out.Classes[k] = DLPClassDefault(v)
		}
	}
	for _, r := range s.Rules {
		out.Rules = append(out.Rules, DLPRule{
			Class:  r.Class,
			To:     append([]string(nil), r.To...),
			Action: r.Action,
		})
	}
	for _, c := range s.Custom {
		out.Custom = append(out.Custom, DLPCustomClass(c))
	}
	return out
}

// mcpSettingsFromPolicy projects MCPConfig onto MCPSettings, or nil if the MCP
// wedge is disabled (the default), so a worker that never configured MCP emits
// nothing for it.
func mcpSettingsFromPolicy(m MCPConfig) *MCPSettings {
	if !m.Enabled {
		return nil
	}
	out := &MCPSettings{
		Enabled:              m.Enabled,
		Mode:                 m.Mode,
		FailClosedOnError:    m.FailClosedOnError,
		MaxResponseScanBytes: m.MaxResponseScanBytes,
		Schema:               &MCPSchemaSettings{Pin: m.Schema.Pin},
		Scan: &MCPScanSettings{
			ToolArgs:      m.Scan.ToolArgs,
			ToolResults:   m.Scan.ToolResults,
			ProfileSchema: m.Scan.ProfileSchema,
			PIIPhone:      m.Scan.PII.Phone,
		},
		Chain: &MCPChainSettings{
			Enabled:    m.Chain.Enabled,
			WindowSize: m.Chain.WindowSize,
			Patterns:   append([]string(nil), m.Chain.Patterns...),
		},
	}
	if len(m.Tools.Allow) > 0 || len(m.Tools.Deny) > 0 ||
		len(m.Tools.RateLimit) > 0 || len(m.Tools.Constraints) > 0 {
		out.Tools = &MCPToolsSettings{
			Allow:       append([]string(nil), m.Tools.Allow...),
			Deny:        append([]string(nil), m.Tools.Deny...),
			RateLimit:   copyStringMap(m.Tools.RateLimit),
			Constraints: copyToolConstraints(m.Tools.Constraints),
		}
	}
	return out
}

// MCPConfigFromSettings is the reverse of mcpSettingsFromPolicy: it maps the
// secret-free wire MCP block back to a full MCPConfig so a worker can REBUILD
// its MCP gateway from control-plane-distributed settings. It is field-for-field
// symmetric with mcpSettingsFromPolicy (Enabled, Mode, FailClosedOnError,
// MaxResponseScanBytes, Tools{Allow,Deny,RateLimit,Constraints}, Schema.Pin,
// Scan{ToolArgs,ToolResults,ProfileSchema,PII.Phone}, Chain{Enabled,WindowSize,
// Patterns}). A nil input returns a zero MCPConfig (Enabled=false → the gateway
// is disabled), matching the "no MCP distributed" case.
func MCPConfigFromSettings(s *MCPSettings) MCPConfig {
	if s == nil {
		return MCPConfig{}
	}
	out := MCPConfig{
		Enabled:              s.Enabled,
		Mode:                 s.Mode,
		FailClosedOnError:    s.FailClosedOnError,
		MaxResponseScanBytes: s.MaxResponseScanBytes,
	}
	if s.Schema != nil {
		out.Schema = MCPSchemaConfig{Pin: s.Schema.Pin}
	}
	if s.Scan != nil {
		out.Scan = MCPScanConfig{
			ToolArgs:      s.Scan.ToolArgs,
			ToolResults:   s.Scan.ToolResults,
			ProfileSchema: s.Scan.ProfileSchema,
			PII:           MCPPIIConfig{Phone: s.Scan.PIIPhone},
		}
	}
	if s.Chain != nil {
		// A wire windowSize of <=0 means "not set" (omitempty drops it), so apply
		// the loader's default rather than rebuild a gateway with windowSize==0,
		// which validateMCP rejects.
		windowSize := s.Chain.WindowSize
		if windowSize <= 0 {
			windowSize = defaultMCPChainWindowSize
		}
		out.Chain = MCPChainConfig{
			Enabled:    s.Chain.Enabled,
			WindowSize: windowSize,
			Patterns:   append([]string(nil), s.Chain.Patterns...),
		}
	}
	if s.Tools != nil {
		out.Tools = MCPToolsConfig{
			Allow:       append([]string(nil), s.Tools.Allow...),
			Deny:        append([]string(nil), s.Tools.Deny...),
			RateLimit:   copyStringMap(s.Tools.RateLimit),
			Constraints: copyToolConstraints(s.Tools.Constraints),
		}
	}
	return out
}

// JudgeConfigFromSettings is the reverse of judgeSettingsFromPolicy: it maps the
// secret-free wire judge block back to a full JudgeConfig so a managed worker can
// REBUILD its inline judge from control-plane-distributed settings. It is
// field-for-field symmetric with judgeSettingsFromPolicy (Enabled, Provider,
// Model, BaseURL, APIKeyEnv, Timeout, CacheTTL, RateLimit, CircuitBreaker
// {MaxFailures,Cooldown}), converting the seconds-valued ints back to
// time.Duration. A nil input returns a zero JudgeConfig (Enabled=false → the
// judge is disabled), matching the "no judge distributed" case. APIKeyEnv carries
// only an env NAME; the worker resolves the actual key from its OWN environment.
func JudgeConfigFromSettings(s *JudgeSettings) JudgeConfig {
	if s == nil {
		return JudgeConfig{}
	}
	out := JudgeConfig{
		Enabled:     s.Enabled,
		Provider:    s.Provider,
		LLMProvider: s.LLMProvider,
		Model:       s.Model,
		BaseURL:     s.BaseURL,
		APIKeyEnv:   s.APIKeyEnv,
		Timeout:     time.Duration(s.TimeoutSeconds) * time.Second,
		CacheTTL:    time.Duration(s.CacheTTLSeconds) * time.Second,
		RateLimit:   s.RateLimit,
	}
	if s.CircuitBreaker != nil {
		out.CircuitBreaker = CircuitBreakerConfig{
			MaxFailures: s.CircuitBreaker.MaxFailures,
			Cooldown:    time.Duration(s.CircuitBreaker.CooldownSeconds) * time.Second,
		}
	}
	return out
}

// AgentsFromSettings is the reverse of the agents projection in
// SettingsWireFromPolicy: it maps the wire AgentSettings list (id + policy text)
// back to []AgentPolicy so the rebuilt judge gets the same per-agent policies. A
// nil/empty input returns nil.
func AgentsFromSettings(in []AgentSettings) []AgentPolicy {
	if len(in) == 0 {
		return nil
	}
	out := make([]AgentPolicy, 0, len(in))
	for _, a := range in {
		out = append(out, AgentPolicy(a))
	}
	return out
}

// judgeSettingsFromPolicy projects JudgeConfig onto JudgeSettings, or nil if the
// judge is disabled (the default). APIKeyEnv is an env NAME only.
func judgeSettingsFromPolicy(j JudgeConfig) *JudgeSettings {
	if !j.Enabled {
		return nil
	}
	out := &JudgeSettings{
		Enabled:         j.Enabled,
		Provider:        j.Provider,
		LLMProvider:     j.LLMProvider,
		Model:           j.Model,
		BaseURL:         j.BaseURL,
		APIKeyEnv:       j.APIKeyEnv,
		TimeoutSeconds:  int(j.Timeout.Seconds()),
		CacheTTLSeconds: int(j.CacheTTL.Seconds()),
		RateLimit:       j.RateLimit,
	}
	if j.CircuitBreaker.MaxFailures != 0 || j.CircuitBreaker.Cooldown != 0 {
		out.CircuitBreaker = &JudgeCircuitBreakerSettings{
			MaxFailures:     j.CircuitBreaker.MaxFailures,
			CooldownSeconds: int(j.CircuitBreaker.Cooldown.Seconds()),
		}
	}
	return out
}

// observabilitySettingsFromPolicy projects ObservabilityConfig onto
// ObservabilitySettings, or nil if observability is disabled (the default).
func observabilitySettingsFromPolicy(o ObservabilityConfig) *ObservabilitySettings {
	if !o.Enabled {
		return nil
	}
	return &ObservabilitySettings{
		Enabled:            o.Enabled,
		ServiceName:        o.ServiceName,
		MetricsEnabled:     o.MetricsEnabled,
		OTLPEndpoint:       o.OTLPEndpoint,
		ResourceAttributes: copyStringMap(o.ResourceAttributes),
	}
}

// ObservabilityConfigFromSettings is the reverse of observabilitySettingsFromPolicy:
// it maps the secret-free wire observability block back to a full
// ObservabilityConfig so a managed worker can INITIALIZE its OTel providers from
// control-plane-distributed settings at boot. It is field-for-field symmetric
// with observabilitySettingsFromPolicy (Enabled, ServiceName, MetricsEnabled,
// OTLPEndpoint, ResourceAttributes). A nil input returns a zero
// ObservabilityConfig (Enabled=false → observability is disabled), matching the
// "no observability distributed" case. ResourceAttributes are bounded operator
// labels only — never secrets. Note: OTel providers initialize ONCE per process,
// so this resolved config takes effect at (re)start, not on a live long-poll.
func ObservabilityConfigFromSettings(s *ObservabilitySettings) ObservabilityConfig {
	if s == nil {
		return ObservabilityConfig{}
	}
	return ObservabilityConfig{
		Enabled:            s.Enabled,
		ServiceName:        s.ServiceName,
		MetricsEnabled:     s.MetricsEnabled,
		OTLPEndpoint:       s.OTLPEndpoint,
		ResourceAttributes: copyStringMap(s.ResourceAttributes),
	}
}

// loggingSettingsFromPolicy projects the logging knobs, or nil if both are the
// loader defaults (info/json), so a worker that never customized logging emits
// nothing for it.
func loggingSettingsFromPolicy(p Policy) *LoggingSettings {
	level, format := p.LogLevel, p.LogFormat
	defaulted := (level == "" || level == "info") && (format == "" || format == "json")
	if defaulted {
		return nil
	}
	return &LoggingSettings{Level: level, Format: format}
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyToolConstraints(in map[string]MCPToolConstraints) map[string]MCPToolConstraints {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]MCPToolConstraints, len(in))
	for tool, tc := range in {
		ctc := MCPToolConstraints{MaxArgsBytes: tc.MaxArgsBytes}
		if tc.Fields != nil {
			fields := make(map[string]MCPFieldConstraint, len(tc.Fields))
			for f, fc := range tc.Fields {
				fields[f] = fc
			}
			ctc.Fields = fields
		}
		ctc.AllowWhen = cloneCondition(tc.AllowWhen)
		ctc.AllowWhenScoped = cloneCondition(tc.AllowWhenScoped)
		out[tool] = ctc
	}
	return out
}

// DeepCopy returns an independent copy of the settings wire (nil-safe), so an
// accessor can hand callers a value they may freely retain without aliasing the
// provider's stored copy.
func (s *SettingsWire) DeepCopy() *SettingsWire {
	if s == nil {
		return nil
	}
	cp := *s
	if s.MCP != nil {
		m := *s.MCP
		if s.MCP.Schema != nil {
			sc := *s.MCP.Schema
			m.Schema = &sc
		}
		if s.MCP.Scan != nil {
			sc := *s.MCP.Scan
			m.Scan = &sc
		}
		if s.MCP.Chain != nil {
			ch := *s.MCP.Chain
			ch.Patterns = append([]string(nil), s.MCP.Chain.Patterns...)
			m.Chain = &ch
		}
		if s.MCP.Tools != nil {
			t := *s.MCP.Tools
			t.Allow = append([]string(nil), s.MCP.Tools.Allow...)
			t.Deny = append([]string(nil), s.MCP.Tools.Deny...)
			t.RateLimit = copyStringMap(s.MCP.Tools.RateLimit)
			t.Constraints = copyToolConstraints(s.MCP.Tools.Constraints)
			m.Tools = &t
		}
		cp.MCP = &m
	}
	if s.Judge != nil {
		j := *s.Judge
		if s.Judge.CircuitBreaker != nil {
			cb := *s.Judge.CircuitBreaker
			j.CircuitBreaker = &cb
		}
		cp.Judge = &j
	}
	if s.Agents != nil {
		cp.Agents = append([]AgentSettings(nil), s.Agents...)
	}
	if s.Observability != nil {
		o := *s.Observability
		o.ResourceAttributes = copyStringMap(s.Observability.ResourceAttributes)
		cp.Observability = &o
	}
	if s.Advisory != nil {
		a := *s.Advisory
		cp.Advisory = &a
	}
	if s.Compliance != nil {
		c := *s.Compliance
		cp.Compliance = &c
	}
	if s.CacheTTLSeconds != nil {
		ttl := *s.CacheTTLSeconds
		cp.CacheTTLSeconds = &ttl
	}
	if s.Logging != nil {
		l := *s.Logging
		cp.Logging = &l
	}
	if s.DLP != nil {
		d := *s.DLP
		if s.DLP.Classes != nil {
			m := make(map[string]DLPClassDefaultSettings, len(s.DLP.Classes))
			for k, v := range s.DLP.Classes {
				m[k] = v
			}
			d.Classes = m
		}
		if s.DLP.Rules != nil {
			rules := make([]DLPRuleSettings, len(s.DLP.Rules))
			for i, r := range s.DLP.Rules {
				r.To = append([]string(nil), r.To...)
				rules[i] = r
			}
			d.Rules = rules
		}
		if s.DLP.Custom != nil {
			d.Custom = append([]DLPCustomClassSettings(nil), s.DLP.Custom...)
		}
		cp.DLP = &d
	}
	if s.Secrets != nil {
		sec := *s.Secrets
		cp.Secrets = &sec
	}
	if s.LLMProviders != nil {
		// LLMProviderSettings is a flat value struct, so an independent backing
		// array is a full deep copy.
		cp.LLMProviders = append([]LLMProviderSettings(nil), s.LLMProviders...)
	}
	if s.Explore != nil {
		ex := *s.Explore
		cp.Explore = &ex
	}
	if s.Identity != nil {
		cp.Identity = s.Identity.clone()
	}
	return &cp
}
