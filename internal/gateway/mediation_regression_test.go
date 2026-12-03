package gateway

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/pipeline"
	"github.com/intern_ali/aegismcp/internal/policy"
)

func initializedClient(t *testing.T, gw *Gateway, auth *identity.AuthorizationContext) *protocolClient {
	t.Helper()
	client := liveClient(t, gw, auth)
	if response := client.request("initialize", map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{}, "clientInfo": map[string]string{"name": "mediation regression", "version": "1"}}); response.Error != nil {
		t.Fatal(response.Error)
	}
	client.notify("notifications/initialized")
	return client
}

func TestMCPMediationWithActualTLSDispatchCounters(t *testing.T) {
	gw, auth, provider, approvals := gatewayFixture(t)
	var transmissions atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		transmissions.Add(1)
		if r.Header.Get("Authorization") != "Bearer mock-synthetic-test-credential-never-production" {
			t.Error("authorized synthetic credential missing at controlled upstream")
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	provider.upstream = upstream
	client := initializedClient(t, gw, auth)
	public, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"})
	if failed {
		t.Fatal(public)
	}
	args := map[string]interface{}{"handle": public["handle"], "destination": "demo/repo"}
	countIntents := func() int {
		t.Helper()
		var count int
		if err := gw.audit.DB().QueryRow("SELECT COUNT(*) FROM execution_intents").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	observe := func(stage string) {
		t.Helper()
		var records int
		if err := gw.audit.DB().QueryRow("SELECT COUNT(*) FROM audit_events").Scan(&records); err != nil {
			t.Fatal(err)
		}
		t.Logf("stage=%s pipeline=%d credential_lookups=%d provider_dispatches=%d tls_receipts=%d intents=%d audit_records=%d", stage, gw.ReferenceMonitor().InvocationCount(), provider.credentials.ResolutionCount(), provider.calls.Load(), transmissions.Load(), countIntents(), records)
	}
	observe("public-read")
	beforeIntents := countIntents()
	beforePipeline := gw.ReferenceMonitor().InvocationCount()
	pending, failed := client.tool("aegis_publish_issue", args)
	if failed || pending["status"] != "approval_required" {
		t.Fatalf("challenge preparation failed: %v", pending)
	}
	if gw.ReferenceMonitor().InvocationCount() != beforePipeline+1 || countIntents() != beforeIntents || provider.calls.Load() != 1 || provider.credentials.ResolutionCount() != 0 || transmissions.Load() != 0 {
		t.Fatal("unapproved request caused a protected side effect or bypassed mediation")
	}
	observe("pending")
	challengeID := pending["challenge_id"].(string)
	if err := approvals.Approve(challengeID); err != nil {
		t.Fatal(err)
	}
	args["challenge_id"] = challengeID
	args["args"] = map[string]interface{}{"title": "substituted after approval"}
	if _, failed := client.tool("aegis_publish_issue", args); !failed {
		t.Fatal("mutated approval dispatched")
	}
	if provider.credentials.ResolutionCount() != 0 || transmissions.Load() != 0 || countIntents() != beforeIntents {
		t.Fatal("substituted approval reached credential acquisition, intent, or TLS upstream")
	}
	observe("mutated")
	delete(args, "args")
	if result, failed := client.tool("aegis_publish_issue", args); failed || result["status"] != "published" {
		t.Fatalf("exact approved operation failed: %v", result)
	}
	if provider.credentials.ResolutionCount() != 1 || transmissions.Load() != 1 {
		t.Fatal("authorized operation did not retrieve once and reach real TLS fixture once")
	}
	observe("approved")
	afterIntents := countIntents()
	if _, failed := client.tool("aegis_publish_issue", args); !failed {
		t.Fatal("approval replay accepted")
	}
	if provider.credentials.ResolutionCount() != 1 || transmissions.Load() != 1 || countIntents() != afterIntents {
		t.Fatal("approval replay reached credential acquisition, intent, or TLS upstream")
	}
	observe("replay")
	if err := gw.policyEng.Reload(&policy.PolicyFile{Version: 2, Default: "deny"}); err != nil {
		t.Fatal(err)
	}
	if _, failed := client.tool("aegis_publish_issue", args); !failed {
		t.Fatal("revoked policy dispatched")
	}
	if provider.credentials.ResolutionCount() != 1 || transmissions.Load() != 1 {
		t.Fatal("revoked operation reached upstream")
	}
	observe("revoked")
}

func TestMCPUnavailableMonitorControlsDenyBeforeProvider(t *testing.T) {
	for _, missing := range []string{"policy", "audit"} {
		t.Run(missing, func(t *testing.T) {
			gw, auth, provider, _ := gatewayFixture(t)
			pol, audit := gw.policyEng, gw.audit
			if missing == "policy" {
				pol = nil
			} else {
				audit = nil
			}
			monitor := pipeline.NewReferenceMonitor(gw.resolver, pol, gw.provStore, gw.dlpScanner, gw.approvalEng, gw.broker, audit)
			gw.SetReferenceMonitor(monitor)
			client := initializedClient(t, gw, auth)
			if _, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"}); !failed {
				t.Fatal("missing security control accepted")
			}
			if monitor.InvocationCount() != 1 || provider.calls.Load() != 0 || provider.credentials.ResolutionCount() != 0 {
				t.Fatal("denied production request bypassed pipeline or reached provider")
			}
		})
	}
}

func TestMCPReadAuthorizesActualResource(t *testing.T) {
	gw, auth, provider, _ := gatewayFixture(t)
	if err := gw.policyEng.Reload(&policy.PolicyFile{Version: 2, Default: "deny", Capabilities: []policy.Capability{
		{ID: "exact-public-read", Principal: "developer", Provider: "mockapi", Actions: []string{"document.read"}, Resources: []string{"demo/public-document"}},
	}}); err != nil {
		t.Fatal(err)
	}
	client := initializedClient(t, gw, auth)
	if result, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"}); failed {
		t.Fatal(result)
	}
	if _, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/confidential-document"}); !failed {
		t.Fatal("confidential resource escaped exact grant")
	}
	if provider.calls.Load() != 1 {
		t.Fatal("unauthorized read reached provider")
	}
}

func TestMCPRateBudgetAdmitsOneExecutionWithoutDoubleCharging(t *testing.T) {
	gw, auth, provider, _ := gatewayFixture(t)
	if err := gw.policyEng.Reload(&policy.PolicyFile{Version: 2, Default: "deny", Capabilities: []policy.Capability{{ID: "one-read", Principal: "developer", Provider: "mockapi", Actions: []string{"document.read"}, Resources: []string{"demo/public-document"}, RequestsPerMinute: 1}}}); err != nil {
		t.Fatal(err)
	}
	client := initializedClient(t, gw, auth)
	if result, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"}); failed {
		t.Fatalf("first execution spent the same rate budget twice: %v", result)
	}
	if _, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"}); !failed {
		t.Fatal("second execution bypassed rate limit")
	}
	if provider.calls.Load() != 1 {
		t.Fatal("rate-denied operation reached provider")
	}
}
