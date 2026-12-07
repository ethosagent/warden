package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The e2e stacks layer docker-compose.e2e.yml (and docker-compose.e2e-identity.yml)
// over docker-compose.control-plane.yml, and use the lab CA under test/e2e/certs.
// deploy/compose/certs only exists where someone ran scripts/gen-certs.sh, so it
// is absent on a fresh checkout such as CI. Every base bind mount from ./certs
// must therefore be replaced in the e2e overlay: either a mount with the same
// container target (compose merges volumes by target) or `volumes: !override`.
// Otherwise the stack works on a developer machine and fails in CI (#838 added
// ./certs/proxy-ca.crt file mounts and the ca-key-init ./certs:/in mount, and the
// e2e suites could not boot).

// e2eOverlayVolumes reads one overlay's per-service volume targets and whether
// the service replaces its volumes wholesale with !override.
func e2eOverlayVolumes(t *testing.T, path string) (targets map[string]map[string]bool, override map[string]bool) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	targets = map[string]map[string]bool{}
	override = map[string]bool{}
	services := mappingValue(doc.Content[0], "services")
	if services == nil {
		return targets, override
	}
	for i := 0; i+1 < len(services.Content); i += 2 {
		name, svc := services.Content[i].Value, services.Content[i+1]
		vols := mappingValue(svc, "volumes")
		if vols == nil {
			continue
		}
		if vols.Tag == "!override" {
			override[name] = true
		}
		targets[name] = map[string]bool{}
		for _, v := range vols.Content {
			if _, tgt, ok := splitVolume(v.Value); ok {
				targets[name][tgt] = true
			}
		}
	}
	return targets, override
}

func mappingValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// splitVolume splits short-syntax "src:target[:mode]".
func splitVolume(v string) (src, target string, ok bool) {
	parts := strings.Split(v, ":")
	if len(parts) < 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func TestE2EOverlaysReplaceHostCertMounts(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "deploy", "compose")

	raw, err := os.ReadFile(filepath.Join(dir, "docker-compose.control-plane.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var baseStack struct {
		Services map[string]struct {
			Volumes []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &baseStack); err != nil {
		t.Fatal(err)
	}
	overlayTargets, overlayOverride := e2eOverlayVolumes(t, filepath.Join(dir, "docker-compose.e2e.yml"))

	checked := 0
	for name, svc := range baseStack.Services {
		for _, v := range svc.Volumes {
			src, tgt, ok := splitVolume(v)
			if !ok || !(src == "./certs" || strings.HasPrefix(src, "./certs/")) {
				continue
			}
			checked++
			if overlayOverride[name] || overlayTargets[name][tgt] {
				continue
			}
			t.Errorf("docker-compose.e2e.yml does not replace base %s mount %q: on a fresh checkout (CI) deploy/compose/certs does not exist, so the e2e stack cannot start. Mount test/e2e/certs at the same target %q, or use `volumes: !override`", name, v, tgt)
		}
	}
	if checked == 0 {
		t.Fatal("found no ./certs mounts in docker-compose.control-plane.yml; this test's premise changed, update it")
	}
}
