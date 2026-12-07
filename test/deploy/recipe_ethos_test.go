package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// ethosImage is the Ethos release the recipe is verified against. Bump it only
// together with a live run of docs/recipes/ethos.md.
const ethosImage = "ethosagent/ethos:1.0.1"

// TestEthosRecipeAgentShape pins what the Ethos recipe relies on: the pinned image
// (no floating tag), the agent on the internal-only network with the worker as its
// only proxy, and the CA env that makes Node trust the dev CA. Node's fetch also
// needs NODE_USE_ENV_PROXY=1 or it goes direct.
func TestEthosRecipeAgentShape(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.ethos.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Services map[string]struct {
			Image       string   `yaml:"image"`
			Networks    []string `yaml:"networks"`
			Ports       []string `yaml:"ports"`
			NetworkMode string   `yaml:"network_mode"`
			Environment []string `yaml:"environment"`
		} `yaml:"services"`
		Networks map[string]struct {
			Internal bool `yaml:"internal"`
		} `yaml:"networks"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	e, ok := f.Services["ethos"]
	if !ok {
		t.Fatal("no ethos service")
	}
	if e.Image != ethosImage {
		t.Errorf("ethos image = %q, want %q", e.Image, ethosImage)
	}
	if len(e.Networks) != 1 || e.Networks[0] != "ethos-internal" || !f.Networks["ethos-internal"].Internal {
		t.Errorf("ethos must sit only on the internal-only ethos-internal network, got %v", e.Networks)
	}
	if len(e.Ports) != 0 || e.NetworkMode != "" {
		t.Errorf("ethos must publish no ports and set no network_mode, got ports=%v network_mode=%q", e.Ports, e.NetworkMode)
	}
	env := map[string]string{}
	for _, kv := range e.Environment {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	for k, want := range map[string]string{
		"HTTPS_PROXY":         "http://worker:8080",
		"HTTP_PROXY":          "http://worker:8080",
		"NODE_USE_ENV_PROXY":  "1",
		"NODE_EXTRA_CA_CERTS": "/etc/warden/certs/proxy-ca.crt",
	} {
		if env[k] != want {
			t.Errorf("ethos env %s = %q, want %q", k, env[k], want)
		}
	}
}
