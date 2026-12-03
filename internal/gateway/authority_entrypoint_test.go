package gateway

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/vault"
)

func TestMCPAuthorityChangesHaveZeroCredentialAndUpstreamEffects(t *testing.T) {
	for _, mutation := range []string{"principal", "context", "workspace", "tool", "origin", "resource", "expired"} {
		t.Run(mutation, func(t *testing.T) {
			gw, auth, provider, approvals := gatewayFixture(t)
			grant := vault.Authority{PolicyVersion: 1, Principal: auth.Principal.ID, ContextID: auth.ID, WorkspaceID: auth.WorkspaceID, Tool: "aegis_publish_issue", Origin: "mock://mockapi", Resources: []string{"demo/repo"}, ExpiresAt: time.Now().Add(time.Hour)}
			switch mutation {
			case "principal":
				grant.Principal = "other"
			case "context":
				grant.ContextID = "other"
			case "workspace":
				grant.WorkspaceID = "other"
			case "tool":
				grant.Tool = "other"
			case "origin":
				grant.Origin = "mock://other"
			case "resource":
				grant.Resources = []string{"demo/other"}
			case "expired":
				grant.ExpiresAt = time.Now().Add(15 * time.Millisecond)
			}
			if err := provider.credentials.SetAuthority("mockapi-demo", grant); err != nil {
				t.Fatal(err)
			}
			var transmissions atomic.Int64
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { transmissions.Add(1) }))
			defer upstream.Close()
			provider.upstream = upstream
			client := initializedClient(t, gw, auth)
			public, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"})
			if failed {
				t.Fatal(public)
			}
			args := map[string]interface{}{"destination": "demo/repo", "handle": public["handle"]}
			pending, failed := client.tool("aegis_publish_issue", args)
			if failed {
				t.Fatal(pending)
			}
			id := pending["challenge_id"].(string)
			if err := approvals.Approve(id); err != nil {
				t.Fatal(err)
			}
			args["challenge_id"] = id
			if mutation == "expired" {
				time.Sleep(20 * time.Millisecond)
			}
			before := gw.ReferenceMonitor().InvocationCount()
			if _, failed := client.tool("aegis_publish_issue", args); !failed {
				t.Fatal("substituted authority executed")
			}
			if gw.ReferenceMonitor().InvocationCount() != before+1 || provider.calls.Load() != 1 || provider.credentials.ResolutionCount() != 0 || transmissions.Load() != 0 {
				t.Fatal("denied entrypoint bypassed mediation, resolved a credential, or reached an executor")
			}
			var reservations int
			if err := gw.audit.DB().QueryRow(`SELECT COUNT(*) FROM execution_reservations WHERE approval_id=?`, id).Scan(&reservations); err != nil || reservations != 0 {
				t.Fatal("unauthorized credential use was reserved")
			}
		})
	}
}

func TestMCPMissingSecurityDependenciesRefuseBeforeExecution(t *testing.T) {
	for _, dependency := range []string{"identity", "policy", "provenance", "scanner", "approval", "broker", "audit", "monitor"} {
		t.Run(dependency, func(t *testing.T) {
			gw, auth, provider, _ := gatewayFixture(t)
			switch dependency {
			case "identity":
				gw.resolver = nil
			case "policy":
				gw.policyEng = nil
			case "provenance":
				gw.provStore = nil
			case "scanner":
				gw.dlpScanner = nil
			case "approval":
				gw.approvalEng = nil
			case "broker":
				gw.broker = nil
			case "audit":
				gw.audit = nil
			case "monitor":
				gw.refMonitor = nil
			}
			client := initializedClient(t, gw, auth)
			if _, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"}); !failed || provider.calls.Load() != 0 || provider.credentials.ResolutionCount() != 0 {
				t.Fatal("missing security dependency reached execution")
			}
		})
	}
}

func TestMCPReservationStorageFailureCannotResolveCredential(t *testing.T) {
	gw, auth, provider, approvals := gatewayFixture(t)
	client := initializedClient(t, gw, auth)
	public, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"})
	if failed {
		t.Fatal(public)
	}
	args := map[string]interface{}{"handle": public["handle"], "destination": "demo/repo"}
	pending, failed := client.tool("aegis_publish_issue", args)
	if failed {
		t.Fatal(pending)
	}
	id := pending["challenge_id"].(string)
	if err := approvals.Approve(id); err != nil {
		t.Fatal(err)
	}
	args["challenge_id"] = id
	if _, err := gw.audit.DB().Exec(`CREATE TRIGGER fixture_reservation_failure BEFORE INSERT ON execution_reservations BEGIN SELECT RAISE(ABORT,'synthetic disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, failed := client.tool("aegis_publish_issue", args); !failed || provider.credentials.ResolutionCount() != 0 || provider.calls.Load() != 1 {
		t.Fatal("failed durable reservation allowed credential or provider access")
	}
	if _, err := gw.audit.DB().Exec(`DROP TRIGGER fixture_reservation_failure`); err != nil {
		t.Fatal(err)
	}
	if result, failed := client.tool("aegis_publish_issue", args); failed || result["status"] != "published" {
		t.Fatal("failed reservation incorrectly consumed the unused approval")
	}
	var reservations int
	if err := gw.audit.DB().QueryRow(`SELECT COUNT(*) FROM execution_reservations WHERE approval_id=?`, id).Scan(&reservations); err != nil || reservations != 1 {
		t.Fatal("actual MCP dispatch lacks its unique durable reservation")
	}
}

func TestMCPRevokedApprovalDoesNotExecute(t *testing.T) {
	gw, auth, provider, approvals := gatewayFixture(t)
	client := initializedClient(t, gw, auth)
	public, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"})
	if failed {
		t.Fatal(public)
	}
	args := map[string]interface{}{"handle": public["handle"], "destination": "demo/repo"}
	pending, failed := client.tool("aegis_publish_issue", args)
	if failed {
		t.Fatal(pending)
	}
	id := pending["challenge_id"].(string)
	if err := approvals.Approve(id); err != nil {
		t.Fatal(err)
	}
	if err := approvals.Deny(id); err != nil {
		t.Fatal(err)
	}
	args["challenge_id"] = id
	if _, failed := client.tool("aegis_publish_issue", args); !failed || provider.credentials.ResolutionCount() != 0 || provider.calls.Load() != 1 {
		t.Fatal("revoked approval reached protected execution")
	}
}
