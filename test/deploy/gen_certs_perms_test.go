package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// #828/#837: the image runs as USER warden (uid 100), which is a real account
// (syslog, _apt) on many hosts, so the dev CA key must be neither world-readable
// nor granted to host uid 100 by an ACL or chown. The stacks copy it with a root
// one-shot (ca-key-init) into a volume owned by 100:101, mode 0400.

func TestGenCertsNeverWidensKeyOrGrantsAUID(t *testing.T) {
	root := repoRoot(t)
	script, err := os.ReadFile(filepath.Join(root, "scripts", "gen-certs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(script)
	for _, banned := range []string{"setfacl", "chown", "WARDEN_UID", "WARDEN_GID", "SKIP_KEY_GRANT", "docker "} {
		for i, line := range strings.Split(s, "\n") {
			if code := strings.TrimSpace(line); !strings.HasPrefix(code, "#") && strings.Contains(code, banned) {
				t.Errorf("gen-certs.sh:%d must not grant another uid access to the key (%q): %s", i+1, banned, code)
			}
		}
	}
	if !strings.Contains(s, `chmod 600 "$KEY"`) {
		t.Error("gen-certs.sh must keep the key at 0600")
	}
	widen := regexp.MustCompile(`chmod\s+(-\w+\s+)?(0?[0-7][0-7][4-7]|[ugoa]*[+=][rwx]*r[rwx]*\s)`)
	for _, f := range []string{"scripts/gen-certs.sh", "scripts/recipe-isolation.sh"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "#") {
				continue
			}
			if loc := widen.FindString(code); loc != "" && !strings.Contains(code, "chmod 600") && !strings.Contains(code, "chmod 0600") {
				t.Errorf("%s:%d widens a file mode (%q)", f, i+1, loc)
			}
		}
	}
}

func TestDocsDoNotRecommendWorldReadableKey(t *testing.T) {
	root := repoRoot(t)
	files := []string{"README.md", "docs/control-plane.md", "docs/docker-end-to-end.md", "docs/setup-guide.md"}
	recipes, _ := filepath.Glob(filepath.Join(root, "docs", "recipes", "*.md"))
	for _, r := range recipes {
		rel, _ := filepath.Rel(root, r)
		files = append(files, rel)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "chmod 644") && strings.Contains(line, "proxy-ca.key") &&
				!strings.Contains(line, "Do not `chmod 644`") && !strings.Contains(line, "never chmod 644") {
				t.Errorf("%s:%d recommends a world-readable CA key: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

func TestEthosStateIsANamedVolume(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.ethos.yml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "${HOME}") || !strings.Contains(s, "- ethos-state:/home/ethos/.ethos") {
		t.Error("the ethos service must keep its state in the ethos-state named volume, not a host bind (a root-created ~/.ethos breaks the uid 1000 user and leaks host config)")
	}
}
