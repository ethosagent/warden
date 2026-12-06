package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"gopkg.in/yaml.v3"
)

// #837: every stack that uses the dev CA key mounts the host key only into the
// one-shot ca-key-init service (read-only, root), which copies it into the
// ca-key volume as 100:101 mode 0400. The proxy and worker services mount that
// volume, never the host file or the host certs directory. The e2e lab keeps its
// own throwaway keys (test/e2e/certs) and is out of scope.

type caKeySvc struct {
	Volumes     []string `yaml:"volumes"`
	DependsOn   any      `yaml:"depends_on"`
	Command     []string `yaml:"command"`
	Entrypoint  []string `yaml:"entrypoint"`
	User        string   `yaml:"user"`
	CapDrop     []string `yaml:"cap_drop"`
	CapAdd      []string `yaml:"cap_add"`
	SecurityOpt []string `yaml:"security_opt"`
	NetworkMode string   `yaml:"network_mode"`
	Restart     string   `yaml:"restart"`
}

type caKeyStack struct {
	Services map[string]caKeySvc `yaml:"services"`
	Volumes  map[string]any      `yaml:"volumes"`
}

// caKeyComposeFiles returns every compose file that may reference the CA key.
func caKeyComposeFiles(t *testing.T) map[string]caKeyStack {
	t.Helper()
	root := repoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, "deploy", "compose", "docker-compose*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, filepath.Join(root, "examples", "mcp-wedge", "docker-compose.yml"))
	out := map[string]caKeyStack{}
	for _, f := range files {
		if strings.Contains(filepath.Base(f), "e2e") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var st caKeyStack
		if err := yaml.Unmarshal(raw, &st); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		rel, _ := filepath.Rel(root, f)
		out[rel] = st
	}
	return out
}

func dependsOnInit(d any) bool {
	switch v := d.(type) {
	case map[string]any:
		_, ok := v["ca-key-init"]
		return ok
	case []any:
		for _, e := range v {
			if e == "ca-key-init" {
				return true
			}
		}
	}
	return false
}

func TestCAKeyOnlyMountedIntoInitService(t *testing.T) {
	inits := 0
	for file, st := range caKeyComposeFiles(t) {
		for name, svc := range st.Services {
			for _, v := range svc.Volumes {
				src := strings.SplitN(v, ":", 2)[0]
				hostCerts := strings.Contains(src, "certs") && !strings.HasSuffix(src, ".crt")
				if name == "ca-key-init" {
					if hostCerts {
						inits++
						if !strings.HasSuffix(v, ":ro") {
							t.Errorf("%s: ca-key-init must mount the host certs read-only: %s", file, v)
						}
					}
					continue
				}
				if hostCerts || strings.Contains(src, "proxy-ca.key") {
					t.Errorf("%s: service %s mounts the host CA key directory/file (%s); mount only proxy-ca.crt, and the key through the ca-key volume", file, name, v)
				}
				if strings.HasPrefix(v, "ca-key:") {
					if v != "ca-key:/etc/warden/ca-key:ro" {
						t.Errorf("%s: service %s must mount the ca-key volume read-only at /etc/warden/ca-key: %s", file, name, v)
					}
					if !dependsOnInit(svc.DependsOn) {
						t.Errorf("%s: service %s mounts ca-key but does not depend on ca-key-init", file, name)
					}
				}
			}
			for _, a := range svc.Command {
				if strings.HasPrefix(a, "--ca-key=") && a != "--ca-key=/etc/warden/ca-key/proxy-ca.key" {
					t.Errorf("%s: service %s reads the key from %s, want the ca-key volume", file, name, a)
				}
			}
		}
	}
	if inits < 7 {
		t.Errorf("found %d ca-key-init services mounting the host certs, want one per stack (>= 7: base, control-plane, ethos, zeroclaw, hermes, openclaw, mcp-wedge)", inits)
	}
}

func TestCAKeyInitCopiesWithTightOwnershipAndMode(t *testing.T) {
	copyRE := regexp.MustCompile(`chown warden:warden /out [^\n]*\n`)
	for file, st := range caKeyComposeFiles(t) {
		init, ok := st.Services["ca-key-init"]
		if !ok || len(init.Entrypoint) == 0 {
			continue // overlays only re-point the image
		}
		script := strings.Join(init.Entrypoint, "\n")
		if !copyRE.MatchString(script) || !strings.Contains(script, "chmod 0400 /out/") {
			t.Errorf("%s: ca-key-init must chown warden:warden and chmod 0400 the copied key:\n%s", file, script)
		}
		if init.NetworkMode != "none" || init.Restart != "no" || init.User != "0:0" {
			t.Errorf("%s: ca-key-init must be a no-network one-shot as root (network_mode=%q restart=%q user=%q)", file, init.NetworkMode, init.Restart, init.User)
		}
		if strings.Join(init.CapDrop, ",") != "ALL" || strings.Join(init.CapAdd, ",") != "CHOWN,DAC_OVERRIDE,FOWNER" ||
			strings.Join(init.SecurityOpt, ",") != "no-new-privileges:true" {
			t.Errorf("%s: ca-key-init must drop ALL caps, add back only CHOWN,DAC_OVERRIDE,FOWNER, and set no-new-privileges (got drop=%v add=%v opt=%v)", file, init.CapDrop, init.CapAdd, init.SecurityOpt)
		}
		if _, ok := st.Volumes["ca-key"]; !ok {
			t.Errorf("%s: no ca-key volume declared", file)
		}
	}
}

func TestEveryCAKeyStackHasTheInitService(t *testing.T) {
	root := repoRoot(t)
	for _, stack := range documentedComposeStacks {
		if strings.Contains(strings.Join(stack, " "), "e2e") {
			continue
		}
		merged := loadComposeStack(t, root, stack)
		for name, svc := range merged {
			if svc.Sources["/etc/warden/ca-key"] != "ca-key" {
				continue
			}
			if _, ok := merged["ca-key-init"]; !ok {
				t.Errorf("stack %v: %s mounts ca-key but the stack has no ca-key-init", stack, name)
			}
		}
	}
}

// The image's warden user must be uid 100 / gid 101 (the docs and the ca-key
// volume ownership rely on it); ca-key-init chowns by name, so it follows the image.
func TestImageWardenUserIsNamedWarden(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "adduser -S warden -G warden") {
		t.Error("ca-key-init chowns to warden:warden; the Dockerfile must create that user and group")
	}
}

// gen-certs.sh leaves the key 0600, owned by the caller, with no named-user ACL.
func TestGenCertsKeyIsOwnerOnly(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("openssl is required: %v", err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cmd := exec.Command(bash, filepath.Join(repoRoot(t), "scripts", "gen-certs.sh"))
	cmd.Env = []string{"OUT_DIR=" + out, "DAYS=1", "PATH=" + filepath.Dir(openssl) + ":/usr/bin:/bin"}
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gen-certs.sh: %v\n%s", err, o)
	}
	key := filepath.Join(out, "proxy-ca.key")
	fi, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v, want 0600", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		t.Errorf("key owner is not the current user (%v)", fi.Sys())
	}
	if getfacl, err := exec.LookPath("getfacl"); err == nil {
		acl, _ := exec.Command(getfacl, "-n", "-p", key).Output()
		for _, l := range strings.Split(string(acl), "\n") {
			if strings.HasPrefix(l, "user:") && !strings.HasPrefix(l, "user::") {
				t.Errorf("key has a named-user ACL entry: %s", l)
			}
		}
	}
}
