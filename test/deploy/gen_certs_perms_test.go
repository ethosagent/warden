package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// #828: the image runs as USER warden (uid 100), so on Linux a bind-mounted CA
// key owned by the host user with mode 0600 cannot be read for --ca-key and the
// stacks fail to start. gen-certs.sh grants that uid read access (ACL, or a
// docker chown) instead of widening the mode; nothing may recommend or apply
// chmod 644.

func TestGenCertsNeverWidensKeyMode(t *testing.T) {
	root := repoRoot(t)
	script, err := os.ReadFile(filepath.Join(root, "scripts", "gen-certs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(script)
	for _, want := range []string{`WARDEN_UID="${WARDEN_UID:-100}"`, `setfacl -m "u:${WARDEN_UID}:r"`, `chown "${WARDEN_UID}:${WARDEN_GID}"`} {
		if !strings.Contains(s, want) {
			t.Errorf("gen-certs.sh must grant the container user key access: missing %q", want)
		}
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
				t.Errorf("%s:%d widens a file mode (%q); grant uid 100 access with an ACL or chown instead", f, i+1, loc)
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

var alpinePin = regexp.MustCompile(`alpine:[0-9.]+@sha256:[0-9a-f]{64}`)

func dockerfileAlpinePin(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	m := alpinePin.FindAllString(string(b), -1)
	if len(m) == 0 {
		t.Fatal("no digest-pinned alpine image in the Dockerfile")
	}
	return m[len(m)-1] // the final stage
}

func TestGenCertsImagePinMatchesDockerfile(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "gen-certs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if got := alpinePin.FindString(string(b)); got != dockerfileAlpinePin(t) {
		t.Fatalf("gen-certs.sh CHOWN_IMAGE %q must equal the Dockerfile's final-stage pin %q", got, dockerfileAlpinePin(t))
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
