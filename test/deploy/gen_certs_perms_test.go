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

// toolBin builds a PATH directory holding only the named host tools (symlinks)
// plus the given shim scripts, so a test controls which of setfacl, docker and
// uname the script sees and never reaches Docker Hub.
func toolBin(t *testing.T, tools []string, shims map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range tools {
		if _, shimmed := shims[tool]; shimmed {
			continue
		}
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Fatalf("%s is a hard dependency of this test: %v", tool, err)
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range shims {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

var genCertsTools = []string{"openssl", "dirname", "mkdir", "chmod", "uname", "getent", "cut"}

// runGenCerts runs gen-certs.sh with exactly the given PATH; it returns the key
// path, stdout, stderr and the exit error.
func runGenCerts(t *testing.T, out, path string, extraEnv ...string) (string, string, string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, filepath.Join(repoRoot(t), "scripts", "gen-certs.sh"))
	cmd.Env = append([]string{"OUT_DIR=" + out, "DAYS=1", "PATH=" + path}, extraEnv...)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err = cmd.Run()
	return filepath.Join(out, "proxy-ca.key"), so.String(), se.String(), err
}

func TestGenCertsGrantsACLUnverifiedWithoutDocker(t *testing.T) {
	if _, err := exec.LookPath("setfacl"); err != nil {
		t.Fatalf("setfacl is needed to test the ACL path: %v", err)
	}
	bin := toolBin(t, append([]string{"setfacl", "getfacl"}, genCertsTools...), nil)
	key, stdout, stderr, err := runGenCerts(t, t.TempDir(), bin)
	if err != nil {
		t.Fatalf("gen-certs.sh: %v\n%s", err, stderr)
	}
	getfacl, _ := exec.LookPath("getfacl")
	acl, _ := exec.Command(getfacl, "-n", "-p", key).Output()
	if !strings.Contains(string(acl), "user:100:r--") {
		t.Fatalf("key has no read ACL for uid 100:\n%s", acl)
	}
	if !strings.Contains(stdout, "UNVERIFIED") {
		t.Errorf("without docker the ACL must be reported unverified:\n%s", stdout)
	}
	if fi, _ := os.Stat(key); fi.Mode().Perm()&0o027 != 0 {
		t.Errorf("key mode %v is readable by other or writable by group", fi.Mode().Perm())
	}
}

func TestGenCertsWarnsWithoutSetfaclOrDocker(t *testing.T) {
	bin := toolBin(t, genCertsTools, nil)
	key, _, stderr, err := runGenCerts(t, t.TempDir(), bin)
	if err != nil {
		t.Fatalf("a failed grant must warn, not fail: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "could not make") || !strings.Contains(stderr, "sudo chown 100:101") {
		t.Errorf("expected the warning with the sudo chown fix on stderr:\n%s", stderr)
	}
	if fi, _ := os.Stat(key); fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v, want 0600", fi.Mode().Perm())
	}
}

// fakeDocker records its arguments; "run ... head" (the container read) fails and
// every other run (the chown) succeeds, which is what rootless Docker looks like
// after an ACL: the read fails, so the script must fall through to the chown.
const fakeDocker = `echo "$@" >> "$FAKE_DOCKER_LOG"
case "$1" in
info) exit 0 ;;
run) case "$*" in *" head "*) exit 1 ;; esac; exit 0 ;;
esac
exit 1
`

func TestGenCertsFallsThroughToChownWhenContainerCannotRead(t *testing.T) {
	log := filepath.Join(t.TempDir(), "docker.log")
	bin := toolBin(t, append([]string{"setfacl"}, genCertsTools...), map[string]string{"docker": fakeDocker})
	_, stdout, stderr, err := runGenCerts(t, t.TempDir(), bin, "FAKE_DOCKER_LOG="+log)
	if err != nil {
		t.Fatalf("gen-certs.sh: %v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "chowned to 100:101") {
		t.Errorf("a failed container read must fall through to the chown:\n%s", stdout)
	}
	calls, _ := os.ReadFile(log)
	pin := dockerfileAlpinePin(t)
	for _, line := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		if strings.HasPrefix(line, "run ") && (!strings.Contains(line, pin) || !strings.Contains(line, "--pull missing")) {
			t.Errorf("docker run must use the digest-pinned image and --pull missing: %s", line)
		}
	}
	if !strings.Contains(string(calls), "--user 100:101") {
		t.Errorf("the read check must run as the warden uid:gid:\n%s", calls)
	}
}

func TestGenCertsExistingKeyIsFixedAndMacIsSkipped(t *testing.T) {
	out := t.TempDir()
	bin := toolBin(t, genCertsTools, nil)
	if _, _, stderr, err := runGenCerts(t, out, bin); err != nil {
		t.Fatalf("first run: %v\n%s", err, stderr)
	}
	log := filepath.Join(t.TempDir(), "docker.log")
	bin = toolBin(t, genCertsTools, map[string]string{"docker": "echo \"$@\" >> \"$FAKE_DOCKER_LOG\"\nexit 0\n"})
	_, stdout, stderr, err := runGenCerts(t, out, bin, "FAKE_DOCKER_LOG="+log)
	if err != nil {
		t.Fatalf("existing key run: %v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "refusing to overwrite") || !strings.Contains(stdout, "chowned to 100:101") {
		t.Errorf("an existing key must still get the grant:\n%s", stdout)
	}
	bin = toolBin(t, genCertsTools, map[string]string{"uname": "echo Darwin\n"})
	_, stdout, _, err = runGenCerts(t, out, bin)
	if err != nil || !strings.Contains(stdout, "skipped on macOS") {
		t.Errorf("Darwin must skip the grant (err=%v):\n%s", err, stdout)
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
