package deploy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/keys"
	"github.com/ethosagent/warden/internal/keys/adapters/signer"
)

// The stock control-plane recipe is signed by default (W-P2-SBND-07, #733),
// checked statically: its structure, and that the config files it mounts load as
// the control plane and the workers load them.

type bundlesRecipe struct {
	Services map[string]struct {
		User        string   `yaml:"user"`
		NetworkMode string   `yaml:"network_mode"`
		Entrypoint  []string `yaml:"entrypoint"`
		Command     []string `yaml:"command"`
		Volumes     []string `yaml:"volumes"`
		DependsOn   any      `yaml:"depends_on"`
	} `yaml:"services"`
	Volumes map[string]any `yaml:"volumes"`
}

func TestBundlesOverlayStructure(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.control-plane.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var o bundlesRecipe
	if err := yaml.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	cp := strings.Join(o.Services["control-plane"].Command, " ")
	for _, want := range []string{"--policy-store=versioned", "--state-dir=/data"} {
		if !strings.Contains(cp, want) {
			t.Errorf("control-plane command lacks %s", want)
		}
	}
	// --bundles stays unset on purpose: with the versioned store, a state dir and
	// keys.enabled the control plane resolves to require, and --bundles=off or
	// offer would be an opt-out of the stock recipe.
	if strings.Contains(cp, "--bundles") {
		t.Errorf("control-plane command sets --bundles; the stock recipe leaves it unset so it resolves to require: %s", cp)
	}
	pins := o.Services["cp-pins"]
	if pins.User != "" {
		t.Errorf("cp-pins runs as %q; it must run as the image's warden user", pins.User)
	}
	if pins.NetworkMode != "none" {
		t.Errorf("cp-pins network_mode = %q, want none", pins.NetworkMode)
	}
	if strings.Contains(strings.Join(pins.Entrypoint, " "), "chmod 0777") {
		t.Error("cp-pins opens its volume to everyone")
	}
	if _, ok := o.Volumes["cp-pins"]; !ok {
		t.Error("the cp-pins volume is not declared")
	}
	for _, w := range []string{"worker-1", "worker-2"} {
		s := o.Services[w]
		joined := strings.Join(s.Volumes, " ")
		if !strings.Contains(joined, "config.worker.yaml:/etc/warden/config.yaml:ro") ||
			!strings.Contains(joined, "cp-pins:/etc/warden/pins:ro") {
			t.Errorf("%s volumes = %v, want the worker config and the read-only pin volume", w, s.Volumes)
		}
		if !strings.Contains(fmt.Sprint(s.DependsOn), "cp-pins") {
			t.Errorf("%s does not depend on cp-pins: %v", w, s.DependsOn)
		}
		if len(s.Entrypoint) != 0 {
			t.Errorf("%s overrides its entrypoint (%v); the config is mounted instead of rewritten", w, s.Entrypoint)
		}
	}
}

// TestBundlesOverlayConfigsLoad: the control-plane file enables keys with a
// manual bundle key, and the worker file loads with the pin file the cp-pins
// service writes (a real exported JWKS stands in for it).
func TestBundlesOverlayConfigsLoad(t *testing.T) {
	root := repoRoot(t)
	kc, err := config.LoadKeys(filepath.Join(root, "configs", "config.control-plane.yaml"))
	if err != nil {
		t.Fatalf("control-plane config: %v", err)
	}
	if !kc.Enabled || kc.Bundle.RotationInterval != 0 {
		t.Errorf("keys = %+v, want enabled with a manual bundle key", kc)
	}

	sg, err := signer.GenerateLocal(keys.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := keys.PublicJWK(sg.Public(), sg.Alg())
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(keys.JWKS{Keys: []keys.JWK{jwk}})
	pinFile := filepath.Join(t.TempDir(), "bundle-keys.json")
	if err := os.WriteFile(pinFile, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	wcfg, err := os.ReadFile(filepath.Join(root, "configs", "config.worker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	const mounted = "/etc/warden/pins/bundle-keys.json"
	if !strings.Contains(string(wcfg), mounted) {
		t.Fatalf("the worker config does not pin %s", mounted)
	}
	local := filepath.Join(t.TempDir(), "worker.yaml")
	if err := os.WriteFile(local, []byte(strings.ReplaceAll(string(wcfg), mounted, pinFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	prov, err := config.NewLocalYAMLProvider(local)
	if err != nil {
		t.Fatalf("worker config: %v", err)
	}
	pol, err := prov.GetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if got := pol.ControlPlane.BundleKeys; len(got) != 1 || got[0].Kid != jwk.Kid {
		t.Errorf("pinned keys = %v, want the exported key %s", got, jwk.Kid)
	}
}

// TestBundlesWorkerConfigOnlyAddsThePin: the stock worker config (the bundles
// overlay's worker config, folded into it) pins the bundle keys and does not opt
// out of the signed-bundle default.
func TestBundlesWorkerConfigOnlyAddsThePin(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "configs", "config.worker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ControlPlane map[string]any `yaml:"controlPlane"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ControlPlane["bundleKeysFile"] == nil {
		t.Error("the stock worker config has no controlPlane.bundleKeysFile")
	}
	if _, optedOut := doc.ControlPlane["requireSignedBundles"]; optedOut {
		t.Error("the stock worker config must keep the require-signed-bundles default, not set requireSignedBundles")
	}
}

// The quickstart stack (deploy/compose/docker-compose.yml) is signed by default
// (#788), the same shape as the control-plane recipe: a versioned store with no
// --bundles flag, a network-less cp-pins one-shot, and a proxy that depends on it
// and mounts the pins read-only.
func TestQuickstartComposeIsSignedByDefault(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var o bundlesRecipe
	if err := yaml.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	cp := strings.Join(o.Services["control-plane"].Command, " ")
	for _, want := range []string{"--policy-store=versioned", "--state-dir=/data"} {
		if !strings.Contains(cp, want) {
			t.Errorf("control-plane command lacks %s", want)
		}
	}
	if strings.Contains(cp, "--bundles") {
		t.Errorf("control-plane command sets --bundles; the quickstart leaves it unset so it resolves to require: %s", cp)
	}
	if !strings.Contains(strings.Join(o.Services["control-plane"].Volumes, " "), "config.cp-served.quickstart.yaml:/etc/warden/config.yaml:ro") {
		t.Errorf("control-plane does not mount the quickstart config: %v", o.Services["control-plane"].Volumes)
	}
	pins := o.Services["cp-pins"]
	if pins.User != "" {
		t.Errorf("cp-pins runs as %q; it must run as the image's warden user", pins.User)
	}
	if pins.NetworkMode != "none" {
		t.Errorf("cp-pins network_mode = %q, want none", pins.NetworkMode)
	}
	if strings.Contains(strings.Join(pins.Entrypoint, " "), "chmod 0777") {
		t.Error("cp-pins opens its volume to everyone")
	}
	if _, ok := o.Volumes["cp-pins"]; !ok {
		t.Error("no cp-pins volume")
	}
	proxy := o.Services["proxy"]
	if !strings.Contains(strings.Join(proxy.Volumes, " "), "cp-pins:/etc/warden/pins:ro") {
		t.Errorf("proxy volumes = %v, want the read-only pin volume", proxy.Volumes)
	}
	if !strings.Contains(fmt.Sprint(proxy.DependsOn), "cp-pins") {
		t.Errorf("proxy does not depend on cp-pins: %v", proxy.DependsOn)
	}
	if len(proxy.Entrypoint) != 0 {
		t.Errorf("proxy overrides its entrypoint (%v)", proxy.Entrypoint)
	}
}

// The quickstart control-plane config enables bundle keys (manual rotation) and
// serves the same policy as config.cp-served.yaml; every worker config an overlay
// can mount pins the exported keys and does not opt out of signed bundles.
func TestQuickstartConfigsAreSigned(t *testing.T) {
	root := repoRoot(t)
	kc, err := config.LoadKeys(filepath.Join(root, "configs", "config.cp-served.quickstart.yaml"))
	if err != nil {
		t.Fatalf("quickstart control-plane config: %v", err)
	}
	if !kc.Enabled || kc.Bundle.RotationInterval != 0 {
		t.Errorf("keys = %+v, want enabled with a manual bundle key", kc)
	}
	load := func(name string) map[string]any {
		raw, err := os.ReadFile(filepath.Join(root, "configs", name))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return doc
	}
	quick := load("config.cp-served.quickstart.yaml")
	delete(quick, "keys")
	if !reflect.DeepEqual(quick, load("config.cp-served.yaml")) {
		t.Error("config.cp-served.quickstart.yaml differs from config.cp-served.yaml beyond the keys block")
	}
	for _, rel := range []string{
		"configs/config.example-worker.yaml",
		"configs/config.recipe-worker.yaml",
		"configs/config.ethos-worker.yaml",
		"configs/config.ethos-sso-worker.yaml",
		"configs/config.openrouter-worker.yaml",
		"deploy/compose/siem/worker.yaml",
	} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			ControlPlane map[string]any `yaml:"controlPlane"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if doc.ControlPlane["bundleKeysFile"] != "/etc/warden/pins/bundle-keys.json" {
			t.Errorf("%s: controlPlane.bundleKeysFile = %v, want the mounted pin file", rel, doc.ControlPlane["bundleKeysFile"])
		}
		if _, optedOut := doc.ControlPlane["requireSignedBundles"]; optedOut {
			t.Errorf("%s opts out of signed bundles", rel)
		}
	}
}
