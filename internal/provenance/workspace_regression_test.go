package provenance_test

import (
	"testing"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/provenance"
)

func TestWorkspaceChecksRejectMissingAuthorityAndCopiedMutation(t *testing.T) {
	wm := provenance.NewWorkspaceManager()
	for _, pair := range [][2]string{{"", ""}, {"known", ""}, {"unknown", "unknown"}} {
		if wm.EvaluateWorkspaceFlow(pair[0], pair[1]) == nil {
			t.Fatal("missing workspace authority failed open")
		}
	}
	if wm.RegisterWorkspace(nil) == nil {
		t.Fatal("nil workspace accepted")
	}
	w := &provenance.WorkspaceBoundary{ID: "known", MaxClassification: identity.ClassPublic, AllowedDestinations: []string{"fixture.example"}}
	if err := wm.RegisterWorkspace(w); err != nil {
		t.Fatal(err)
	}
	w.MaxClassification = identity.ClassRestricted
	w.AllowedDestinations[0] = "changed.example"
	if wm.EvaluateDestinationClearance("known", "fixture.example", identity.ClassConfidential) == nil {
		t.Fatal("classification ceiling ignored or mutable registration accepted")
	}
	if wm.EvaluateDestinationClearance("known", "changed.example", identity.ClassPublic) == nil {
		t.Fatal("caller changed destination authority")
	}
	if wm.EvaluateDestinationClearance("unknown", "fixture.example", identity.ClassPublic) == nil {
		t.Fatal("public data bypassed explicit workspace authority")
	}
	if err := wm.EvaluateDestinationClearance("known", "fixture.example", identity.ClassPublic); err != nil {
		t.Fatal("known public destination denied")
	}
}
