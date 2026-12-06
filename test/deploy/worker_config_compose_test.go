package deploy

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Static check that a worker config a compose stack mounts can actually be
// satisfied by that stack: the token env vars it reads are set on the service,
// and the files it reads (pins, CA) sit under a mount of the service. It merges
// compose files the way `docker compose -f a -f b` does (services by name,
// volumes by target, environment by name), so overlays are checked as a whole.

// documentedComposeStacks lists every compose file combination the docs and the
// file headers tell an operator to run. A compose file under deploy/compose that
// appears in none of them fails TestEveryComposeFileIsInAStack, so a new file
// has to be added here.
var documentedComposeStacks = [][]string{
	{"docker-compose.yml"},
	{"docker-compose.yml", "docker-compose.siem.yml"},
	{"docker-compose.yml", "docker-compose.openrouter.yml"},
	{"docker-compose.yml", "docker-compose.identity.yml"},
	{"docker-compose.ethos.yml"},
	{"docker-compose.ethos.yml", "docker-compose.identity.yml"},
	{"docker-compose.ethos.yml", "docker-compose.ethos-sso.yml"},
	{"docker-compose.hermes.yml"},
	{"docker-compose.zeroclaw.yml"},
	{"docker-compose.openclaw.yml"},
	{"docker-compose.control-plane.yml"},
	{"docker-compose.control-plane.yml", "docker-compose.identity.yml"},
	{"docker-compose.control-plane.yml", "docker-compose.identity.yml", "docker-compose.claude-code.yml"},
	{"docker-compose.control-plane.yml", "docker-compose.identity.yml", "docker-compose.claude-code.subject-token.yml"},
	{"docker-compose.control-plane.yml", "docker-compose.identity.yml", "docker-compose.codex.yml"},
	{"docker-compose.control-plane.yml", "docker-compose.identity.yml", "docker-compose.codex.subject-token.yml"},
	{"docker-compose.control-plane.yml", "docker-compose.e2e.yml", "docker-compose.identity.yml", "docker-compose.e2e-identity.yml"},
}

// pendingFix lists stacks whose worker config is known not to be satisfiable
// yet; each is skipped with its tracking issue and must be removed when fixed.
var pendingFix = map[string]string{
	"docker-compose.ethos.yml":                             "#786",
	"docker-compose.ethos.yml+docker-compose.identity.yml": "#786",
}

type composeSvc struct {
	Env     map[string]bool // names of environment variables set
	Targets []string        // container mount targets
	Config  string          // host path of the file mounted at /etc/warden/config.yaml
}

func loadComposeStack(t *testing.T, root string, files []string) map[string]*composeSvc {
	t.Helper()
	dir := filepath.Join(root, "deploy", "compose")
	type volKey = string
	vols := map[string]map[volKey]string{} // service -> target -> source
	envs := map[string]map[string]bool{}
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Services map[string]struct {
				Environment yaml.Node `yaml:"environment"`
				Volumes     []any     `yaml:"volumes"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for name, s := range doc.Services {
			if vols[name] == nil {
				vols[name] = map[string]string{}
				envs[name] = map[string]bool{}
			}
			switch s.Environment.Kind {
			case yaml.SequenceNode:
				for _, n := range s.Environment.Content {
					envs[name][strings.SplitN(n.Value, "=", 2)[0]] = true
				}
			case yaml.MappingNode:
				for i := 0; i+1 < len(s.Environment.Content); i += 2 {
					envs[name][s.Environment.Content[i].Value] = true
				}
			}
			for _, v := range s.Volumes {
				str, ok := v.(string)
				if !ok {
					t.Fatalf("%s: service %s has a long-form volume; extend the test", f, name)
				}
				parts := strings.Split(str, ":")
				if len(parts) < 2 {
					t.Fatalf("%s: service %s volume %q has no target", f, name, str)
				}
				vols[name][parts[1]] = parts[0]
			}
		}
	}
	out := map[string]*composeSvc{}
	for name, m := range vols {
		s := &composeSvc{Env: envs[name]}
		for target, src := range m {
			s.Targets = append(s.Targets, target)
			if target == "/etc/warden/config.yaml" {
				s.Config = filepath.Clean(filepath.Join(dir, src))
			}
		}
		sort.Strings(s.Targets)
		out[name] = s
	}
	return out
}

func yamlPath(m map[string]any, path ...string) (any, bool) {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = mm[p]; !ok {
			return nil, false
		}
	}
	return cur, true
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)`)

func collectEnvRefs(v any, out map[string]bool) {
	switch x := v.(type) {
	case string:
		for _, m := range envRef.FindAllStringSubmatch(x, -1) {
			out[m[1]] = true
		}
	case map[string]any:
		for _, e := range x {
			collectEnvRefs(e, out)
		}
	case []any:
		for _, e := range x {
			collectEnvRefs(e, out)
		}
	}
}

func covered(targets []string, file string) bool {
	for _, tg := range targets {
		if file == tg || strings.HasPrefix(file, strings.TrimSuffix(tg, "/")+"/") {
			return true
		}
	}
	return false
}

// workerConfigProblems returns what a service cannot satisfy of the worker
// config it mounts; nil for a config that is not a managed worker config.
func workerConfigProblems(cfg map[string]any, svc *composeSvc) []string {
	if _, ok := yamlPath(cfg, "controlPlane", "endpoint"); !ok {
		return nil
	}
	var probs []string
	for _, p := range [][]string{
		{"controlPlane", "tokenEnv"},
		{"controlPlane", "enrollment", "tokenEnv"},
		{"central", "tokenEnv"},
	} {
		if v, ok := yamlPath(cfg, p...); ok {
			name, _ := v.(string)
			if !svc.Env[name] {
				probs = append(probs, fmt.Sprintf("%s reads env %q, which the service does not set", strings.Join(p, "."), name))
			}
		}
	}
	for _, p := range [][]string{
		{"controlPlane", "bundleKeysFile"},
		{"controlPlane", "caCert"},
		{"central", "caCert"},
	} {
		if v, ok := yamlPath(cfg, p...); ok {
			file, _ := v.(string)
			if !covered(svc.Targets, file) {
				probs = append(probs, fmt.Sprintf("%s = %s is under no mount of the service (mounts: %v)", strings.Join(p, "."), file, svc.Targets))
			}
		}
	}
	refs := map[string]bool{}
	collectEnvRefs(cfg, refs)
	for name := range refs {
		if !svc.Env[name] {
			probs = append(probs, fmt.Sprintf("config references ${%s}, which the service does not set", name))
		}
	}
	sort.Strings(probs)
	return probs
}

func readYAMLMap(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

func TestComposeWorkerConfigsAreSatisfiedByTheirStack(t *testing.T) {
	root := repoRoot(t)
	for _, files := range documentedComposeStacks {
		key := strings.Join(files, "+")
		t.Run(key, func(t *testing.T) {
			if issue, ok := pendingFix[key]; ok {
				t.Skipf("worker config not satisfiable yet, tracked in %s", issue)
			}
			for name, svc := range loadComposeStack(t, root, files) {
				if svc.Config == "" {
					continue
				}
				cfg := readYAMLMap(t, svc.Config)
				probs := workerConfigProblems(cfg, svc)
				for _, p := range probs {
					t.Errorf("service %s mounts %s: %s", name, strings.TrimPrefix(svc.Config, root+"/"), p)
				}
			}
		})
	}
}

func TestEveryComposeFileIsInAStack(t *testing.T) {
	root := repoRoot(t)
	all, err := filepath.Glob(filepath.Join(root, "deploy", "compose", "docker-compose*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	in := map[string]bool{}
	for _, s := range documentedComposeStacks {
		for _, f := range s {
			in[f] = true
		}
	}
	for _, f := range all {
		if b := filepath.Base(f); !in[b] {
			t.Errorf("%s is in no entry of documentedComposeStacks", b)
		}
	}
	for f := range in {
		if _, err := os.Stat(filepath.Join(root, "deploy", "compose", f)); err != nil {
			t.Errorf("documentedComposeStacks names a missing file: %s", f)
		}
	}
}

// docs/siem.md: the overlay's worker config is the example worker config plus
// audit.jsonLog. Compare the parsed documents so it cannot drift again.
func TestSIEMWorkerConfigIsExampleWorkerPlusJSONLog(t *testing.T) {
	root := repoRoot(t)
	siem := readYAMLMap(t, filepath.Join(root, "deploy", "compose", "siem", "worker.yaml"))
	example := readYAMLMap(t, filepath.Join(root, "configs", "config.example-worker.yaml"))
	audit, ok := siem["audit"].(map[string]any)
	if !ok || audit["jsonLog"] == nil {
		t.Fatal("siem/worker.yaml has no audit.jsonLog")
	}
	delete(audit, "jsonLog")
	if len(audit) == 0 {
		delete(siem, "audit")
	}
	if !reflect.DeepEqual(siem, example) {
		t.Errorf("siem/worker.yaml differs from configs/config.example-worker.yaml beyond audit.jsonLog:\nsiem:    %v\nexample: %v", siem, example)
	}
}
