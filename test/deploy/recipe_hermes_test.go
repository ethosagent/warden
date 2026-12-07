package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

// hermesImage is the Hermes release the recipe is verified against. Bump it
// together with docs/recipes/hermes.md and re-run the live verification there.
const hermesImage = "nousresearch/hermes-agent:v0.23.6"

// TestHermesRecipePinsExactRelease: the recipe pins an exact semver tag, never
// a moving one (stable, latest), and keeps the proxy and CA wiring Hermes needs.
func TestHermesRecipePinsExactRelease(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.hermes.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Services map[string]struct {
			Image       string   `yaml:"image"`
			Environment []string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	h := f.Services["hermes"]
	if h.Image != hermesImage {
		t.Errorf("hermes image = %q, want %q", h.Image, hermesImage)
	}
	if !regexp.MustCompile(`:v\d+\.\d+\.\d+$`).MatchString(h.Image) {
		t.Errorf("hermes image %q must pin an exact vMAJOR.MINOR.PATCH tag", h.Image)
	}
	have := map[string]bool{}
	for _, e := range h.Environment {
		have[e] = true
	}
	for _, want := range []string{
		"NODE_USE_ENV_PROXY=1",
		"HTTPS_PROXY=http://warden:8080",
		"NODE_EXTRA_CA_CERTS=/etc/warden/certs/proxy-ca.crt",
		"SSL_CERT_FILE=/etc/warden/certs/proxy-ca.crt",
		"REQUESTS_CA_BUNDLE=/etc/warden/certs/proxy-ca.crt",
	} {
		if !have[want] {
			t.Errorf("hermes service is missing env %q", want)
		}
	}
}
