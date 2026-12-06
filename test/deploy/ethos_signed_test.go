package deploy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/ethosagent/warden/internal/config"
)

// #809: the Ethos stacks build Warden from this repo (the published 0.3.0 image
// cannot start them) and run the signed-bundle recipe of the quickstart stack.
// These are static checks; the live boot is `docker compose -f
// deploy/compose/docker-compose.ethos.yml up --build`.

// optOutConfigs are the worker configs that still set requireSignedBundles:
// false, with why. A new entry needs a reason; a stack that can sign must not be
// listed.
var optOutConfigs = map[string]string{
	"config.e2e-worker.yaml":             "e2e lab: its control plane serves unsigned policy on purpose",
	"config.e2e-worker-transparent.yaml": "e2e lab: its control plane serves unsigned policy on purpose",
	"config.e2e-identity-worker.yaml":    "e2e lab: its control plane serves unsigned policy on purpose",
	"config.recipe-worker.yaml":          "hermes/openclaw/zeroclaw recipes: not yet moved to signed bundles (follow-up to #809)",
}

type ethosSvc struct {
	Image     string    `yaml:"image"`
	Build     yaml.Node `yaml:"build"`
	Command   []string  `yaml:"command"`
	Volumes   []string  `yaml:"volumes"`
	DependsOn any       `yaml:"depends_on"`
}

func loadEthosCompose(t *testing.T, file string) (map[string]ethosSvc, map[string]any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", file))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Services map[string]ethosSvc `yaml:"services"`
		Volumes  map[string]any      `yaml:"volumes"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f.Services, f.Volumes
}

// No compose file names the published Warden image: the 0.3.0 default could not
// start the recipes, and a floating default would drift from this checkout.
func TestNoComposeStackDefaultsToAPublishedWardenImage(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no compose files: %v", err)
	}
	for _, f := range files {
		svcs, _ := loadEthosCompose(t, filepath.Base(f))
		for name, s := range svcs {
			if strings.Contains(s.Image, "ethosagent/warden") {
				t.Errorf("%s: service %s uses the published image %q; build from the checkout (build: + image: ${WARDEN_IMAGE:-...})", filepath.Base(f), name, s.Image)
			}
		}
	}
}

// Every Warden service of the Ethos-family recipes builds from the repo.
func TestRecipeWardenServicesBuildLocally(t *testing.T) {
	for file, names := range map[string][]string{
		"docker-compose.ethos.yml":    {"cp-bootstrap", "control-plane", "cp-pins", "worker"},
		"docker-compose.openclaw.yml": {"cp-bootstrap", "control-plane", "warden"},
		"docker-compose.zeroclaw.yml": {"cp-bootstrap", "control-plane", "warden"},
		"docker-compose.hermes.yml":   {"cp-bootstrap", "control-plane", "warden"},
	} {
		svcs, _ := loadEthosCompose(t, file)
		for _, n := range names {
			s, ok := svcs[n]
			if !ok {
				t.Errorf("%s: no service %s", file, n)
				continue
			}
			if s.Build.Kind == 0 {
				t.Errorf("%s: service %s has no build:", file, n)
			}
			if !strings.Contains(s.Image, "${WARDEN_IMAGE:-") {
				t.Errorf("%s: service %s image = %q, want a ${WARDEN_IMAGE:-...} override", file, n, s.Image)
			}
		}
	}
}

// docker-compose.ethos.yml has the quickstart's signed-bundle shape: versioned
// store, no --bundles flag, a cp-pins one-shot, and a worker that waits for it
// and mounts the pins read-only.
func TestEthosComposeIsSignedByDefault(t *testing.T) {
	svcs, vols := loadEthosCompose(t, "docker-compose.ethos.yml")
	cp := strings.Join(svcs["control-plane"].Command, " ")
	for _, want := range []string{"--policy-store=versioned", "--state-dir=/data"} {
		if !strings.Contains(cp, want) {
			t.Errorf("control-plane command lacks %s", want)
		}
	}
	if strings.Contains(cp, "--bundles") {
		t.Errorf("control-plane command sets --bundles; the recipe leaves it unset so it resolves to require: %s", cp)
	}
	if _, ok := vols["cp-pins"]; !ok {
		t.Error("no cp-pins volume")
	}
	if got := strings.Join(svcs["cp-pins"].Volumes, " "); !strings.Contains(got, "config.ethos.yaml:/etc/warden/config.yaml:ro") || !strings.Contains(got, "cp-pins:/data") {
		t.Errorf("cp-pins volumes = %v", svcs["cp-pins"].Volumes)
	}
	w := svcs["worker"]
	if !strings.Contains(strings.Join(w.Volumes, " "), "cp-pins:/etc/warden/pins:ro") {
		t.Errorf("worker volumes = %v, want the read-only pin volume", w.Volumes)
	}
	if !strings.Contains(fmt.Sprint(w.DependsOn), "cp-pins") {
		t.Errorf("worker does not depend on cp-pins: %v", w.DependsOn)
	}
}

// The control-plane config each Ethos stack serves enables bundle keys (manual
// rotation), and the worker config it mounts pins the exported keys.
func TestEthosConfigsAreSigned(t *testing.T) {
	root := repoRoot(t)
	for _, f := range []string{"config.ethos.yaml", "config.ethos-sso.yaml"} {
		kc, err := config.LoadKeys(filepath.Join(root, "configs", f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if !kc.Enabled || kc.Bundle.RotationInterval != 0 {
			t.Errorf("%s: keys = %+v, want enabled with a manual bundle key", f, kc)
		}
	}
	for _, f := range []string{"config.ethos-worker.yaml", "config.ethos-sso-worker.yaml"} {
		doc := readYAMLMap(t, filepath.Join(root, "configs", f))
		if v, _ := yamlPath(doc, "controlPlane", "bundleKeysFile"); v != "/etc/warden/pins/bundle-keys.json" {
			t.Errorf("%s: controlPlane.bundleKeysFile = %v, want the mounted pin file", f, v)
		}
	}
}

// The SSO overlay swaps the control-plane config, so its cp-pins must export the
// keys of that config, not the Ethos one.
func TestEthosSSOPinsExportTheSSOControlPlaneKeys(t *testing.T) {
	svcs, _ := loadEthosCompose(t, "docker-compose.ethos-sso.yml")
	if got := strings.Join(svcs["cp-pins"].Volumes, " "); !strings.Contains(got, "config.ethos-sso.yaml:/etc/warden/config.yaml:ro") {
		t.Errorf("cp-pins volumes = %v, want the SSO control-plane config", svcs["cp-pins"].Volumes)
	}
}

// No stack's worker config opts out of signed bundles, except the listed ones.
// Walks every documented stack, so a new Ethos-style stack is covered.
func TestNoStackWorkerConfigOptsOutOfSignedBundles(t *testing.T) {
	root := repoRoot(t)
	seen := map[string]bool{}
	for _, files := range documentedComposeStacks {
		for name, svc := range loadComposeStack(t, root, files) {
			if svc.Config == "" || seen[svc.Config] {
				continue
			}
			seen[svc.Config] = true
			doc := readYAMLMap(t, svc.Config)
			v, set := yamlPath(doc, "controlPlane", "requireSignedBundles")
			if !set || v != false {
				continue
			}
			base := filepath.Base(svc.Config)
			if _, ok := optOutConfigs[base]; !ok {
				t.Errorf("stack %v service %s mounts %s, which sets requireSignedBundles: false; move the stack to the signed recipe (docs/control-plane.md)", files, name, base)
			}
		}
	}
	for _, f := range []string{"config.ethos-worker.yaml", "config.ethos-sso-worker.yaml"} {
		if _, ok := optOutConfigs[f]; ok {
			t.Errorf("%s must not be an opt-out", f)
		}
	}
}
