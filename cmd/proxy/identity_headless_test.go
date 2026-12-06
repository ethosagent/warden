package main

import (
	"net/url"
	"strings"
	"testing"
)

func TestIdentityHeadlessToken(t *testing.T) {
	a := newAgentCmdRig(t)
	if _, _, err := a.enroll(t); err != nil {
		t.Fatal(err)
	}
	// No login cache, no subject token file: the key alone.
	out, stderr, err := a.run("identity", "token", "--headless", "--agent-key-file", a.keyFile)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(out), "eyJ") {
		t.Fatalf("headless token: %q %v (%s)", out, err, stderr)
	}
	f, _ := a.cp.last.Load().(url.Values)
	if f.Get("grant_type") != "client_credentials" || f.Has("subject_token") || f.Get("client_assertion") == "" {
		t.Errorf("form = %v, want client_credentials with an assertion and no subject token", f)
	}
	if strings.Contains(stderr, strings.TrimSpace(out)) || strings.Contains(stderr, f.Get("client_assertion")) {
		t.Error("stderr holds the token or the assertion")
	}

	// The environment switch is the same.
	a.env["WARDEN_IDENTITY_HEADLESS"] = "true"
	if _, _, err := a.run("identity", "token", "--agent-key-file", a.keyFile); err != nil {
		t.Errorf("WARDEN_IDENTITY_HEADLESS=true: %v", err)
	}
}

func TestIdentityHeadlessRefusals(t *testing.T) {
	a := newAgentCmdRig(t)
	if _, _, err := a.enroll(t); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.run("identity", "token", "--headless", "--agent-key-file", a.keyFile, "--subject-token-file", a.subjectFile); err == nil {
		t.Error("--headless with --subject-token-file was accepted")
	}
	delete(a.env, "WARDEN_IDENTITY_AGENT_ID")
	if _, _, err := a.run("identity", "token", "--headless"); err == nil || !strings.Contains(err.Error(), "--agent-id") {
		t.Errorf("--headless without an agent id = %v, want a refusal naming --agent-id", err)
	}
	// A refused exchange is exit class 4 like any other (nothing is retried).
	a.env["WARDEN_IDENTITY_AGENT_ID"] = "agent-1"
	a.cp.status.Store(401)
	a.cp.code.Store("invalid_client")
	if _, _, err := a.run("identity", "token", "--headless", "--agent-key-file", a.keyFile); err == nil {
		t.Error("a refused headless exchange succeeded")
	}
}

func TestIdentityForwardHeadlessNeedsClientCredential(t *testing.T) {
	a := newAgentCmdRig(t)
	if _, _, err := a.enroll(t); err != nil {
		t.Fatal(err)
	}
	for name, listen := range map[string]string{"loopback": "127.0.0.1:0", "non-loopback": "0.0.0.0:0"} {
		_, _, err := a.run("identity", "forward", "--headless", "--agent-key-file", a.keyFile,
			"--listen", listen, "--worker", "127.0.0.1:1")
		if err == nil || !strings.Contains(err.Error(), "--client-credential-env") {
			t.Errorf("%s: forward --headless without a client credential = %v, want a refusal naming --client-credential-env", name, err)
		}
	}
	// The environment switch is refused the same way.
	a.env["WARDEN_IDENTITY_HEADLESS"] = "1"
	if _, _, err := a.run("identity", "forward", "--agent-key-file", a.keyFile, "--listen", "127.0.0.1:0", "--worker", "127.0.0.1:1"); err == nil {
		t.Error("WARDEN_IDENTITY_HEADLESS=1 forward started without a client credential")
	}
	delete(a.env, "WARDEN_IDENTITY_HEADLESS")

	// With the credential it starts, and a client without it gets 407.
	a.env["FWD_CRED"] = "per-run-secret-value"
	f := startForwardOn(t, a.rig, "--headless", "--agent-key-file", a.keyFile, "--client-credential-env", "FWD_CRED")
	f.waitHealth("valid")
	if _, head := f.connect(""); !strings.HasPrefix(head, "HTTP/1.1 407") {
		t.Fatalf("no credential: head %q, want 407", head)
	}
}
