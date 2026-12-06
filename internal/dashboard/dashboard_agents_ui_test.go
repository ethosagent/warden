package dashboard

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ethosagent/warden/internal/config"
)

// agentsBlock returns the Agents tab's script (agents:begin .. agents:end).
func agentsBlock(t *testing.T, html string) string {
	t.Helper()
	a, b := strings.Index(html, "/* agents:begin */"), strings.Index(html, "/* agents:end */")
	if a < 0 || b < a {
		t.Fatal("index.html has no agents:begin/agents:end script block")
	}
	return html[a:b]
}

// TestSetupAgentRegistry: agentRegistry is true only when the registry seam is
// set and can serve (a state dir). A worker dashboard (no seam) and a control
// plane without a state dir report false, and the key is always present.
func TestSetupAgentRegistry(t *testing.T) {
	for _, c := range []struct {
		name string
		reg  AgentRegistry
		want bool
	}{
		{"no seam (worker dashboard)", nil, false},
		{"seam without a state dir", &fakeAgents{ready: ErrAgentStateRequired}, false},
		{"seam ready", &fakeAgents{}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := NewServer(&fakeDataSource{}, config.Policy{}, emptyProvider())
			if c.reg != nil {
				srv.SetAgentRegistry(c.reg)
			}
			rr := doGet(t, srv.Handler(), "/dashboard/api/setup")
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if string(raw["agentRegistry"]) != map[bool]string{true: "true", false: "false"}[c.want] {
				t.Errorf("agentRegistry = %s, want %v (body %s)", raw["agentRegistry"], c.want, rr.Body.String())
			}
			if got := getSetup(t, srv).AgentRegistry; got != c.want {
				t.Errorf("setupResponse.AgentRegistry = %v, want %v", got, c.want)
			}
		})
	}
}

// TestIndexAgentsTab pins the Agents tab: the nav item is hidden until setup
// says agentRegistry, the page and form exist, every write control is admin
// only, writes go through api() with If-Match, a private JWK is refused
// client-side, and no coordinate or user-supplied value is rendered as markup.
func TestIndexAgentsTab(t *testing.T) {
	html := servedIndex(t)
	for _, want := range []string{
		`id="agentsNav" style="display:none"`,
		`id="page-agents"`,
		`id="ag-list"`,
		`id="ag-form"`,
		`an.style.display=s.agentRegistry===true?'':'none'`,
		`case 'agents':      loadAgents(); break;`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	for _, marker := range []string{`id="ag-new"`, `id="ag-save"`, `id="ag-reload"`, `id="ag-form"`} {
		i := strings.Index(html, marker)
		if i < 0 {
			t.Fatalf("no %s", marker)
		}
		if tag := tagAt(html, i); !strings.Contains(tag, `data-min-role="admin"`) {
			t.Errorf("%s must be admin only: %.160s", marker, tag)
		}
	}
	js := agentsBlock(t, html)
	for _, want := range []string{
		`api('GET','/dashboard/api/agents')`,
		`api('PUT','/dashboard/api/agents/'`,
		`api('POST','/dashboard/api/agents'`,
		`'If-Match':'"r'+e.revision+'"'`,
		`'If-Match':'"r'+a.revision+'"'`,
		`const AG_PRIVATE_MEMBERS=['d',`,
		`ag.canWrite=authMode==='oidc'&&roleAllows('admin')`,
		`window.confirm(`,
		`agent_conflict`,
		`String(k.jkt||'').slice(0,8)`,
		`workers.filter(w=>w.agentID===a.id&&w.online)`,
		`if(w.online&&w.agentID&&!known[w.agentID])`,
		`if(!ag.settings) return 'unknown'`,
		// Headless is replaced by every PUT: the form must carry it, or any
		// UI edit would silently switch an unattended fleet off.
		`document.getElementById('ag-headless').checked=!!(a&&a.headlessEnabled)`,
		`headlessEnabled:document.getElementById('ag-headless').checked`,
		`serviceOwner:document.getElementById('ag-owner').value.trim()`,
		`agServiceBadge(a.serviceOwner)`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("agents script lacks %q", want)
		}
	}
	// Values from the server or the operator are text, never markup, and a key's
	// coordinates are never rendered (the stored key is only re-sent).
	for _, bad := range []string{"innerHTML", "insertAdjacentHTML", "outerHTML", "document.write", "fetch(", ".jwk.x", ".jwk.y", ".x)", "jwk.x"} {
		if strings.Contains(js, bad) {
			t.Errorf("agents script uses %q", bad)
		}
	}
	if !strings.Contains(js, "e.textContent=String(text)") {
		t.Error("agEl must set text with textContent")
	}
}

// TestIndexAgentsCapLiterals pins the capability strings the Agents tab compares
// heartbeats against to the constants workers advertise, so a rename cannot
// leave the console flagging every worker.
func TestIndexAgentsCapLiterals(t *testing.T) {
	want := "const AG_REQUIRE_CAP='" + config.CapIdentityRequireV1 + "', AG_REG_CAP='" + config.CapAgentRegV1 + "';"
	if block := agentsBlock(t, servedIndex(t)); !strings.Contains(block, want) {
		t.Errorf("the Agents script lacks %q", want)
	}
}

// TestIndexAgentsTabMachineCerts pins the machine certificate fields (#378): the
// edit form loads the registered lists, always sends both back (so a save from
// the console cannot drop a certificate), treats a thumbprint typed under
// Revoked as a revocation that leaves Trusted, and a revoked one listed under
// Trusted as an explicit re-trust.
func TestIndexAgentsTabMachineCerts(t *testing.T) {
	script := agentsBlock(t, servedIndex(t))
	html := servedIndex(t)
	for _, want := range []string{`id="ag-certs"`, `id="ag-revoked-certs"`} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	for _, want := range []string{
		`(a.certThumbprints||[]).join('\n')`,
		`(a.revokedCertThumbprints||[]).join('\n')`,
		`certThumbprints:certsTrusted,revokedCertThumbprints:certsRevoked`,
		`newlyRevoked`,
		`code==='cert_in_use'`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the agents script lacks %q", want)
		}
	}
}

// TestIndexServicePrincipalBadgeShared pins #792: the "service (svc:...)" badge
// is one helper (agServiceBadge, in the Agents script) used by the Agents tab
// and by every view that shows a user: the fleet usage table, Top users and
// Activity. A svc: sub with no email shows the badge; anyone else shows text.
func TestIndexServicePrincipalBadgeShared(t *testing.T) {
	html := servedIndex(t)
	for _, want := range []string{
		// The one helper, in the Agents block, and its use by the Agents list.
		`function agServiceBadge(owner,tag){ return agEl(tag||'div','service ('+(owner||'')+')','pill p-allow'); }`,
		`co.appendChild(agServiceBadge(a.serviceOwner));`,
		// The shared user-cell setter and the svc: test.
		`function isServiceSub(sub){ return typeof sub==='string' && sub.indexOf('svc:')===0; }`,
		`if(isServiceSub(sub) && !email){ td.textContent=''; td.appendChild(agServiceBadge(sub,'span')); }`,
		// The three views route through it.
		`else setUserCell(who, u.email, u.sub);`,
		`const who=usageCell(tr, '', 'mono'); setUserCell(who, u.email, u.sub);`,
		`setUserCell(ut, e.user_email, e.user_sub)`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	if !strings.Contains(agentsBlock(t, html), "function agServiceBadge(") {
		t.Error("agServiceBadge must live in the Agents block, next to agEl")
	}
	if n := strings.Count(html, `'service ('+`); n != 1 {
		t.Errorf("%d places build the service badge text, want exactly 1 (the helper)", n)
	}
}
