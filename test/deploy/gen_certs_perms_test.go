package deploy

import (
	"os"
	"os/exec"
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

// TestGenCertsKeyNotOtherReadable runs the script and asserts the key is never
// readable by "other" and never ends up with a looser mode than 0600 + a named
// ACL entry.
func TestGenCertsKeyNotOtherReadable(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Log("openssl not installed; static checks above cover the script")
		return
	}
	out := t.TempDir()
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "gen-certs.sh"))
	cmd.Env = append(os.Environ(), "OUT_DIR="+out, "DAYS=1", "CHOWN_IMAGE=warden-test-image-that-does-not-exist", "PATH="+os.Getenv("PATH"))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gen-certs.sh: %v\n%s", err, b)
	}
	fi, err := os.Stat(filepath.Join(out, "proxy-ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	// With a POSIX ACL the group bits show the mask (r--, 0o040 ok); never other, never group-writable.
	if fi.Mode().Perm()&0o027 != 0 {
		t.Fatalf("key mode %v is readable/writable beyond the owner and mask", fi.Mode().Perm())
	}
}
