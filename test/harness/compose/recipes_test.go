package compose

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/ethosagent/warden/internal/config"
)

// The e2e stack and the single-worker recipes run on per-worker tokens
// (W-P1-WTOK-06): a one-shot cp-bootstrap service registers each worker's token
// on the shared state volume, the control plane runs strict with its own admin
// token, and no container holds the retired shared WARDEN_CP_TOKEN. The
// control-plane recipe itself has moved on to worker certificates (W-P2-WCA-06):
// cp-bootstrap creates the worker CA and registers enrollment tokens, and the
// control plane runs strict-certs. These tests parse the files, so they run
// without Docker.

const composeDir = "../../../deploy/compose/"

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
}

type composeService struct {
	Command     yaml.Node `yaml:"command"`
	Entrypoint  yaml.Node `yaml:"entrypoint"`
	Environment yaml.Node `yaml:"environment"`
	DependsOn   yaml.Node `yaml:"depends_on"`
	NetworkMode string    `yaml:"network_mode"`
	Volumes     []string  `yaml:"volumes"`
}

func loadCompose(t *testing.T, name string) (composeFile, string) {
	t.Helper()
	raw, err := os.ReadFile(composeDir + name)
	if err != nil {
		t.Fatal(err)
	}
	var f composeFile
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	// The text with comments dropped: what a `docker compose config` would show.
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	stripComments(&doc)
	out, err := yaml.Marshal(&doc)
	if err != nil {
		t.Fatal(err)
	}
	return f, string(out)
}

func stripComments(n *yaml.Node) {
	n.HeadComment, n.LineComment, n.FootComment = "", "", ""
	for _, c := range n.Content {
		stripComments(c)
	}
}

// words is a command or entrypoint as one string: a list joined by spaces, or
// the scalar itself.
func words(n yaml.Node) string {
	var list []string
	if n.Decode(&list) == nil {
		return strings.Join(list, " ")
	}
	var s string
	_ = n.Decode(&s)
	return s
}

// env is the environment block as KEY -> value, from either list or map form.
func env(t *testing.T, n yaml.Node) map[string]string {
	t.Helper()
	out := map[string]string{}
	var list []string
	if n.Decode(&list) == nil {
		for _, kv := range list {
			k, v, _ := strings.Cut(kv, "=")
			out[k] = v
		}
		return out
	}
	if err := n.Decode(&out); err != nil && n.Kind != 0 {
		t.Fatalf("environment: %v", err)
	}
	return out
}

// conditions is depends_on as service -> condition (a bare list is
// service_started).
func conditions(t *testing.T, n yaml.Node) map[string]string {
	t.Helper()
	out := map[string]string{}
	var list []string
	if n.Decode(&list) == nil {
		for _, s := range list {
			out[s] = "service_started"
		}
		return out
	}
	var m map[string]struct {
		Condition string `yaml:"condition"`
	}
	if err := n.Decode(&m); err != nil && n.Kind != 0 {
		t.Fatalf("depends_on: %v", err)
	}
	for s, d := range m {
		out[s] = d.Condition
	}
	return out
}

var tokenVar = regexp.MustCompile(`^\$\{(WARDEN_WORKER_\d_TOKEN):-(wwt_[a-z2-7]{52})\}$`)

func TestControlPlaneRecipeUsesPerWorkerTokens(t *testing.T) {
	for _, tc := range []struct {
		file    string
		workers []string
	}{
		{"docker-compose.e2e.yml", []string{"worker-1", "worker-2", "worker-3"}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			f, text := loadCompose(t, tc.file)
			if strings.Contains(text, "WARDEN_CP_TOKEN") {
				t.Errorf("%s still mentions WARDEN_CP_TOKEN", tc.file)
			}
			if strings.Contains(text, "--token-env") {
				t.Errorf("%s still passes --token-env", tc.file)
			}

			seen := map[string]string{}
			for _, w := range tc.workers {
				svc, ok := f.Services[w]
				if !ok {
					t.Fatalf("%s has no %s", tc.file, w)
				}
				if got := conditions(t, svc.DependsOn)["cp-bootstrap"]; got != "service_completed_successfully" {
					t.Errorf("%s: %s depends_on cp-bootstrap with %q, want service_completed_successfully", tc.file, w, got)
				}
				m := tokenVar.FindStringSubmatch(env(t, svc.Environment)["WARDEN_WORKER_TOKEN"])
				if m == nil {
					t.Errorf("%s: %s WARDEN_WORKER_TOKEN is not ${WARDEN_WORKER_N_TOKEN:-<wwt_ dev value>}", tc.file, w)
					continue
				}
				if prev, dup := seen[m[1]]; dup {
					t.Errorf("%s: %s and %s share %s", tc.file, prev, w, m[1])
				}
				seen[m[1]] = w
				if _, ok := env(t, svc.Environment)["WARDEN_PROXY_ID"]; !ok {
					t.Errorf("%s: %s has no WARDEN_PROXY_ID", tc.file, w)
				}
			}

			boot, ok := f.Services["cp-bootstrap"]
			if !ok {
				t.Fatalf("%s has no cp-bootstrap service", tc.file)
			}
			cmd := words(boot.Entrypoint) + " " + words(boot.Command)
			for _, w := range tc.workers {
				if !strings.Contains(cmd, "--proxy-id "+w) && !strings.Contains(cmd, "--proxy-id="+w) {
					t.Errorf("%s: cp-bootstrap does not register %s", tc.file, w)
				}
			}
			for v, w := range seen {
				if got := env(t, boot.Environment)[v]; got == "" {
					t.Errorf("%s: cp-bootstrap has no %s for %s", tc.file, v, w)
				}
				if !strings.Contains(cmd, "--from-env "+v) && !strings.Contains(cmd, "--from-env="+v) {
					t.Errorf("%s: cp-bootstrap does not import %s with --from-env", tc.file, v)
				}
			}
			if !strings.Contains(cmd, "token create") {
				t.Errorf("%s: cp-bootstrap does not run token create", tc.file)
			}
		})
	}

	// The e2e overlay restates the control plane's command: the base file runs
	// strict-certs and the e2e stack keeps strict tokens.
	f, _ := loadCompose(t, "docker-compose.e2e.yml")
	cp := f.Services["control-plane"]
	cmd := words(cp.Command)
	for _, want := range []string{"--require-worker-tokens", "--admin-token-env=WARDEN_CP_ADMIN_TOKEN", "--ca-cert=", "--state-dir=/data"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("e2e control-plane command lacks %s: %s", want, cmd)
		}
	}
	if strings.Contains(cmd, "--require-worker-certs") {
		t.Errorf("e2e control-plane command runs strict-certs: %s", cmd)
	}
}

var enrollVar = regexp.MustCompile(`^\$\{(WARDEN_WORKER_\d_ENROLL):-(wet_[a-z2-7]{52})\}$`)

// TestControlPlaneRecipeUsesWorkerCerts: the control-plane recipe (W-P2-WCA-06)
// enrolls its workers instead of registering tokens, creates the worker CA in a
// volume of its own, and runs strict-certs with no wwt_ or shared token anywhere.
func TestControlPlaneRecipeUsesWorkerCerts(t *testing.T) {
	// The Ethos recipe (#809) follows the same pattern with one worker.
	for _, tc := range []struct {
		file    string
		workers []string // service names; the proxy id is the service name unless proxyID is set
		proxyID map[string]string
		volume  func(w string) string // the worker's state volume mounted at /data
	}{
		{"docker-compose.control-plane.yml", []string{"worker-1", "worker-2"}, nil,
			func(w string) string { return "worker" + strings.TrimPrefix(w, "worker-") + "-data:/data" }},
		{"docker-compose.ethos.yml", []string{"worker"}, map[string]string{"worker": "ethos-worker"},
			func(string) string { return "worker-data:/data" }},
	} {
		t.Run(tc.file, func(t *testing.T) { checkWorkerCertRecipe(t, tc.file, tc.workers, tc.proxyID, tc.volume) })
	}
}

func checkWorkerCertRecipe(t *testing.T, file string, workers []string, proxyID map[string]string, volume func(string) string) {
	t.Helper()
	f, text := loadCompose(t, file)
	for _, banned := range []string{"WARDEN_CP_TOKEN", "--token-env", "wwt_", "WARDEN_WORKER_TOKEN", "--require-worker-tokens"} {
		if strings.Contains(text, banned) {
			t.Errorf("%s still mentions %s", file, banned)
		}
	}

	seen := map[string]string{}
	proxyOf := map[string]string{}
	for _, w := range workers {
		svc, ok := f.Services[w]
		if !ok {
			t.Fatalf("%s has no %s", file, w)
		}
		if got := conditions(t, svc.DependsOn)["cp-bootstrap"]; got != "service_completed_successfully" {
			t.Errorf("%s depends_on cp-bootstrap with %q, want service_completed_successfully", w, got)
		}
		if got := conditions(t, svc.DependsOn)["control-plane"]; got != "service_healthy" {
			t.Errorf("%s depends_on control-plane with %q, want service_healthy", w, got)
		}
		m := enrollVar.FindStringSubmatch(env(t, svc.Environment)["WARDEN_WORKER_ENROLL_TOKEN"])
		if m == nil {
			t.Errorf("%s WARDEN_WORKER_ENROLL_TOKEN is not ${WARDEN_WORKER_N_ENROLL:-<wet_ dev value>}", w)
			continue
		}
		if prev, dup := seen[m[1]]; dup {
			t.Errorf("%s and %s share %s", prev, w, m[1])
		}
		seen[m[1]] = w
		wantID := w
		if id := proxyID[w]; id != "" {
			wantID = id
		}
		if got := env(t, svc.Environment)["WARDEN_PROXY_ID"]; got != wantID {
			t.Errorf("%s WARDEN_PROXY_ID = %q, want %q", w, got, wantID)
		}
		proxyOf[w] = wantID
		if !slices.Contains(svc.Volumes, volume(w)) {
			t.Errorf("%s has no named state volume at /data: %v", w, svc.Volumes)
		}
	}

	boot, ok := f.Services["cp-bootstrap"]
	if !ok {
		t.Fatalf("%s has no cp-bootstrap service", file)
	}
	cmd := words(boot.Entrypoint) + " " + words(boot.Command)
	if !strings.Contains(cmd, "control-plane ca init") || !strings.Contains(cmd, "--key-source file") {
		t.Errorf("cp-bootstrap does not run `ca init --key-source file`: %s", cmd)
	}
	if !strings.Contains(cmd, "-f /ca/intermediate-chain.pem") {
		t.Errorf("cp-bootstrap does not skip ca init when the CA files exist: %s", cmd)
	}
	if strings.Contains(cmd, "token create") && !strings.Contains(cmd, "enroll-token create") {
		t.Errorf("cp-bootstrap still runs the P1 token create: %s", cmd)
	}
	for v, w := range seen {
		if got := env(t, boot.Environment)[v]; got == "" {
			t.Errorf("cp-bootstrap has no %s for %s", v, w)
		} else if got != env(t, f.Services[w].Environment)["WARDEN_WORKER_ENROLL_TOKEN"] {
			t.Errorf("cp-bootstrap and %s disagree on the enrollment token default (%q vs %q)", w, got, env(t, f.Services[w].Environment)["WARDEN_WORKER_ENROLL_TOKEN"])
		}
		if !strings.Contains(cmd, "--from-env "+v) || !strings.Contains(cmd, "--worker-id "+proxyOf[w]) {
			t.Errorf("cp-bootstrap does not enroll-token create %s from %s", w, v)
		}
	}
	if !strings.Contains(cmd, "rm -f /ca/root.key") {
		t.Errorf("cp-bootstrap does not delete root.key after ca init: %s", cmd)
	}
	for name, svc := range f.Services {
		if name == "cp-bootstrap" || name == "control-plane" {
			continue
		}
		for _, v := range svc.Volumes {
			if strings.HasPrefix(v, "cp-ca:") {
				t.Errorf("%s mounts the worker CA volume: %s", name, v)
			}
		}
	}
	caVol := func(vols []string) string {
		for _, v := range vols {
			if strings.HasPrefix(v, "cp-ca:/ca") {
				return v
			}
		}
		return ""
	}
	if boot.NetworkMode != "none" {
		t.Errorf("cp-bootstrap network_mode = %q, want none", boot.NetworkMode)
	}
	if vol := dataVolume(t, f.Services["control-plane"].Volumes); vol == "" || !strings.Contains(strings.Join(boot.Volumes, " "), vol+":/data") {
		t.Errorf("cp-bootstrap does not mount the control plane's state volume %q at /data: %v", vol, boot.Volumes)
	}
	if caVol(boot.Volumes) == "" {
		t.Errorf("cp-bootstrap does not mount the cp-ca volume at /ca: %v", boot.Volumes)
	}

	cp := f.Services["control-plane"]
	ccmd := words(cp.Command)
	for _, want := range []string{"--require-worker-certs", "--admin-token-env=WARDEN_CP_ADMIN_TOKEN", "--ca-cert=", "--state-dir=/data"} {
		if !strings.Contains(ccmd, want) {
			t.Errorf("control-plane command lacks %s: %s", want, ccmd)
		}
	}
	if caVol(cp.Volumes) != "cp-ca:/ca:ro" {
		t.Errorf("control-plane does not mount cp-ca read-only at /ca: %v", cp.Volumes)
	}
	if !slices.Contains(cp.Volumes, "cp-data:/data") {
		t.Errorf("control-plane lost its cp-data state volume: %v", cp.Volumes)
	}
	if got := conditions(t, cp.DependsOn)["cp-bootstrap"]; got != "service_completed_successfully" {
		t.Errorf("control-plane depends_on cp-bootstrap with %q, want service_completed_successfully", got)
	}
	if !strings.HasPrefix(env(t, cp.Environment)["WARDEN_CP_ADMIN_TOKEN"], "${WARDEN_CP_ADMIN_TOKEN:-") {
		t.Errorf("control-plane WARDEN_CP_ADMIN_TOKEN = %q, want a ${WARDEN_CP_ADMIN_TOKEN:-dev} default", env(t, cp.Environment)["WARDEN_CP_ADMIN_TOKEN"])
	}
}

// The shared worker configs name the in-container variable, so two workers can
// share one file and still hold different tokens.
func TestWorkerConfigsUseWorkerTokenEnv(t *testing.T) {
	for _, name := range []string{"config.e2e-worker.yaml", "config.e2e-worker-transparent.yaml", "config.e2e-identity-worker.yaml"} {
		raw, err := os.ReadFile("../../../configs/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "WARDEN_CP_TOKEN") {
			t.Errorf("%s still names WARDEN_CP_TOKEN", name)
		}
		if n := strings.Count(string(raw), "tokenEnv: WARDEN_WORKER_TOKEN"); n != 2 {
			t.Errorf("%s: %d tokenEnv: WARDEN_WORKER_TOKEN lines, want 2 (controlPlane and central)", name, n)
		}
	}
}

// The control-plane recipe's worker configs enroll instead (W-P2-WCA-06): an
// enrollment variable, a state directory, and no bearer variable at all.
func TestWorkerConfigsEnroll(t *testing.T) {
	for _, name := range []string{"config.worker.yaml", "config.ethos-worker.yaml", "config.ethos-sso-worker.yaml"} {
		raw, err := os.ReadFile("../../../configs/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			ControlPlane struct {
				TokenEnv   string `yaml:"tokenEnv"`
				StateDir   string `yaml:"stateDir"`
				Enrollment struct {
					TokenEnv string `yaml:"tokenEnv"`
				} `yaml:"enrollment"`
			} `yaml:"controlPlane"`
			Central struct {
				TokenEnv string `yaml:"tokenEnv"`
			} `yaml:"central"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if doc.ControlPlane.TokenEnv != "" || doc.Central.TokenEnv != "" {
			t.Errorf("%s still names a bearer token variable (%q, %q)", name, doc.ControlPlane.TokenEnv, doc.Central.TokenEnv)
		}
		if doc.ControlPlane.Enrollment.TokenEnv != "WARDEN_WORKER_ENROLL_TOKEN" {
			t.Errorf("%s: enrollment.tokenEnv = %q", name, doc.ControlPlane.Enrollment.TokenEnv)
		}
		if doc.ControlPlane.StateDir != "/data/cp" {
			t.Errorf("%s: controlPlane.stateDir = %q, want /data/cp", name, doc.ControlPlane.StateDir)
		}
	}
}

// The control-plane configs the recipe mounts carry a workerCA block that loads
// and keeps its chain and key in the cp-ca volume (/ca).
func TestControlPlaneConfigsWorkerCA(t *testing.T) {
	for _, name := range []string{"config.control-plane.yaml", "config.ethos.yaml", "config.ethos-sso.yaml"} {
		wc, err := config.LoadWorkerCA("../../../configs/" + name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !wc.Enabled || wc.KeySource != config.WorkerCAKeySourceFile {
			t.Errorf("%s: workerCA = %+v, want enabled with keySource file", name, wc)
		}
		for _, f := range []string{wc.CertFile, wc.KeyFile} {
			if !strings.HasPrefix(f, "/ca/") {
				t.Errorf("%s: %q is not under /ca", name, f)
			}
		}
	}
}

// .env.example documents the variables with the same fake dev values the
// compose defaults use, and nothing else.
func TestComposeEnvExampleMatchesDefaults(t *testing.T) {
	raw, err := os.ReadFile(composeDir + ".env.example")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range strings.Split(string(raw), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			k, v, _ := strings.Cut(l, "=")
			got[k] = v
		}
	}
	var keys []string
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := "WARDEN_CP_ADMIN_TOKEN WARDEN_WORKER_1_ENROLL WARDEN_WORKER_1_TOKEN WARDEN_WORKER_2_ENROLL WARDEN_WORKER_2_TOKEN WARDEN_WORKER_3_TOKEN"
	if strings.Join(keys, " ") != want {
		t.Fatalf(".env.example keys = %v, want %s", keys, want)
	}
	e2e, _ := loadCompose(t, "docker-compose.e2e.yml")
	for i, w := range []string{"worker-1", "worker-2", "worker-3"} {
		m := tokenVar.FindStringSubmatch(env(t, e2e.Services[w].Environment)["WARDEN_WORKER_TOKEN"])
		if m == nil {
			t.Fatalf("%s token default is malformed", w)
		}
		if got[m[1]] != m[2] {
			t.Errorf(".env.example %s = %q, compose default %q (worker %d)", m[1], got[m[1]], m[2], i+1)
		}
	}
	base, _ := loadCompose(t, "docker-compose.control-plane.yml")
	for _, w := range []string{"worker-1", "worker-2"} {
		m := enrollVar.FindStringSubmatch(env(t, base.Services[w].Environment)["WARDEN_WORKER_ENROLL_TOKEN"])
		if m == nil {
			t.Fatalf("%s enrollment default is malformed", w)
		}
		if got[m[1]] != m[2] {
			t.Errorf(".env.example %s = %q, compose default %q", m[1], got[m[1]], m[2])
		}
	}
	// The Ethos recipe enrolls one worker for a certificate (#809).
	ethos, _ := loadCompose(t, "docker-compose.ethos.yml")
	m := enrollVar.FindStringSubmatch(env(t, ethos.Services["worker"].Environment)["WARDEN_WORKER_ENROLL_TOKEN"])
	if m == nil || got[m[1]] != m[2] {
		t.Errorf("docker-compose.ethos.yml: worker enrollment default does not match .env.example")
	}
	if a := env(t, ethos.Services["control-plane"].Environment)["WARDEN_CP_ADMIN_TOKEN"]; a != "${WARDEN_CP_ADMIN_TOKEN:-"+got["WARDEN_CP_ADMIN_TOKEN"]+"}" {
		t.Errorf("docker-compose.ethos.yml: WARDEN_CP_ADMIN_TOKEN default %q does not match .env.example", a)
	}
	for _, tc := range singleWorkerRecipes {
		f, _ := loadCompose(t, tc.file)
		m := tokenVar.FindStringSubmatch(env(t, f.Services[tc.worker].Environment)["WARDEN_WORKER_TOKEN"])
		if m == nil || got[m[1]] != m[2] {
			t.Errorf("%s: worker token default does not match .env.example", tc.file)
		}
		if a := env(t, f.Services[tc.cp].Environment)["WARDEN_CP_ADMIN_TOKEN"]; a != "${WARDEN_CP_ADMIN_TOKEN:-"+got["WARDEN_CP_ADMIN_TOKEN"]+"}" {
			t.Errorf("%s: WARDEN_CP_ADMIN_TOKEN default %q does not match .env.example", tc.file, a)
		}
	}
	if !regexp.MustCompile(`^dev-`).MatchString(got["WARDEN_CP_ADMIN_TOKEN"]) {
		t.Errorf("WARDEN_CP_ADMIN_TOKEN is not an obvious dev placeholder")
	}
}

// The remaining recipes (W-P1-WTOK-11) follow the same pattern. Each runs one
// control plane and one worker, so the worker holds WARDEN_WORKER_1_TOKEN.
var singleWorkerRecipes = []struct {
	file, cp, worker, proxyID string
}{
	{"docker-compose.yml", "control-plane", "proxy", "warden-worker"},
	{"docker-compose.hermes.yml", "control-plane", "warden", "hermes-worker"},
	{"docker-compose.openclaw.yml", "control-plane", "warden", "openclaw-worker"},
	{"docker-compose.zeroclaw.yml", "control-plane", "warden", "zeroclaw-worker"},
}

func TestRecipesUsePerWorkerTokens(t *testing.T) {
	for _, tc := range singleWorkerRecipes {
		t.Run(tc.file, func(t *testing.T) {
			f, text := loadCompose(t, tc.file)
			if strings.Contains(text, "WARDEN_CP_TOKEN") {
				t.Errorf("%s still mentions WARDEN_CP_TOKEN", tc.file)
			}
			if strings.Contains(text, "--token-env") {
				t.Errorf("%s still passes --token-env", tc.file)
			}

			cp := f.Services[tc.cp]
			cmd := words(cp.Command)
			for _, want := range []string{"--require-worker-tokens", "--admin-token-env=WARDEN_CP_ADMIN_TOKEN", "--ca-cert=", "--ca-key=", "--state-dir=/data"} {
				if !strings.Contains(cmd, want) {
					t.Errorf("%s: control-plane command lacks %s: %s", tc.file, want, cmd)
				}
			}
			if got := conditions(t, cp.DependsOn)["cp-bootstrap"]; got != "service_completed_successfully" {
				t.Errorf("%s: control-plane depends_on cp-bootstrap with %q, want service_completed_successfully", tc.file, got)
			}
			if !strings.HasPrefix(env(t, cp.Environment)["WARDEN_CP_ADMIN_TOKEN"], "${WARDEN_CP_ADMIN_TOKEN:-") {
				t.Errorf("%s: control-plane WARDEN_CP_ADMIN_TOKEN = %q, want a ${WARDEN_CP_ADMIN_TOKEN:-dev} default", tc.file, env(t, cp.Environment)["WARDEN_CP_ADMIN_TOKEN"])
			}

			w := f.Services[tc.worker]
			if got := conditions(t, w.DependsOn)["cp-bootstrap"]; got != "service_completed_successfully" {
				t.Errorf("%s: %s depends_on cp-bootstrap with %q, want service_completed_successfully", tc.file, tc.worker, got)
			}
			m := tokenVar.FindStringSubmatch(env(t, w.Environment)["WARDEN_WORKER_TOKEN"])
			if m == nil || m[1] != "WARDEN_WORKER_1_TOKEN" {
				t.Fatalf("%s: %s WARDEN_WORKER_TOKEN is not ${WARDEN_WORKER_1_TOKEN:-<wwt_ dev value>}", tc.file, tc.worker)
			}
			if got := env(t, w.Environment)["WARDEN_PROXY_ID"]; got != tc.proxyID {
				t.Errorf("%s: %s WARDEN_PROXY_ID = %q, want %q", tc.file, tc.worker, got, tc.proxyID)
			}

			boot, ok := f.Services["cp-bootstrap"]
			if !ok {
				t.Fatalf("%s has no cp-bootstrap service", tc.file)
			}
			bcmd := words(boot.Entrypoint) + " " + words(boot.Command)
			if !strings.Contains(bcmd, "--proxy-id "+tc.proxyID) {
				t.Errorf("%s: cp-bootstrap does not register %s", tc.file, tc.proxyID)
			}
			if !strings.Contains(bcmd, "--from-env WARDEN_WORKER_1_TOKEN") || !strings.Contains(bcmd, "token create") {
				t.Errorf("%s: cp-bootstrap does not import WARDEN_WORKER_1_TOKEN with token create --from-env", tc.file)
			}
			if env(t, boot.Environment)["WARDEN_WORKER_1_TOKEN"] != env(t, w.Environment)["WARDEN_WORKER_TOKEN"] {
				t.Errorf("%s: cp-bootstrap and %s disagree on the worker token default", tc.file, tc.worker)
			}
			if got := boot.NetworkMode; got != "none" {
				t.Errorf("%s: cp-bootstrap network_mode = %q, want none", tc.file, got)
			}
			// The bootstrap must write to the volume the control plane mounts at /data.
			if vol := dataVolume(t, cp.Volumes); vol == "" || !strings.Contains(strings.Join(boot.Volumes, " "), vol+":/data") {
				t.Errorf("%s: cp-bootstrap does not mount the control plane's state volume %q at /data", tc.file, vol)
			}
		})
	}
}

// dataVolume is the named volume the service mounts at /data.
func dataVolume(t *testing.T, vols []string) string {
	t.Helper()
	for _, v := range vols {
		if name, rest, ok := strings.Cut(v, ":"); ok && strings.HasPrefix(rest, "/data") && !strings.HasPrefix(name, ".") {
			return name
		}
	}
	return ""
}

// The shipped examples carry no reference to the retired shared token.
func TestNoSharedCPTokenInShippedExamples(t *testing.T) {
	var paths []string
	for _, glob := range []string{composeDir + "*", "../../../configs/*"} {
		m, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, m...)
	}
	paths = append(paths, "../../../docs/demo-dlp.md")
	for _, p := range paths {
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "WARDEN_CP_TOKEN") {
			t.Errorf("%s mentions WARDEN_CP_TOKEN", p)
		}
	}
}

func TestSampleWorkerConfigsUseWorkerTokenEnv(t *testing.T) {
	for _, name := range []string{"config.example-worker.yaml", "config.recipe-worker.yaml", "config.openrouter-worker.yaml"} {
		raw, err := os.ReadFile("../../../configs/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(raw), "tokenEnv: WARDEN_WORKER_TOKEN"); n != 2 {
			t.Errorf("%s: %d tokenEnv: WARDEN_WORKER_TOKEN lines, want 2", name, n)
		}
	}
}
