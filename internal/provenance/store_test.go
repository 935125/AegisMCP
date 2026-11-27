// Package provenance_test validates provenance DAG, handle lifecycle, and IFC.
package provenance_test

import (
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/provenance"
)

func TestRegisterAndResolve(t *testing.T) {
	store := provenance.NewStore(1000)
	obj, err := store.Register("ctx-1", identity.ClassPublic, "test.read", nil, []byte("test content"), time.Hour, 1)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !hasPrefix(obj.ID, "data_") {
		t.Errorf("expected handle prefix 'data_', got %q", obj.ID)
	}

	resolved, err := store.Resolve(obj.ID, "ctx-1")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.ID != obj.ID {
		t.Errorf("resolved ID mismatch: %q vs %q", resolved.ID, obj.ID)
	}
}

func TestCrossContextAccessDenied(t *testing.T) {
	store := provenance.NewStore(1000)
	obj, _ := store.Register("ctx-owner", identity.ClassConfidential, "test.read", nil, []byte("secret"), time.Hour, 1)
	_, err := store.Resolve(obj.ID, "ctx-attacker")
	if err == nil {
		t.Error("expected cross-context access to be denied, got nil error")
	}
}

func TestClassificationInheritance(t *testing.T) {
	store := provenance.NewStore(1000)
	pub, _ := store.Register("ctx-1", identity.ClassPublic, "read", nil, []byte("public"), time.Hour, 1)
	conf, _ := store.Register("ctx-1", identity.ClassConfidential, "read", nil, []byte("confidential"), time.Hour, 1)

	// Derived object from both parents — must inherit the highest classification.
	derived, err := store.Register("ctx-1", identity.ClassPublic, "transform",
		[]string{pub.ID, conf.ID}, []byte("combined"), time.Hour, 1)
	if err != nil {
		t.Fatalf("Register derived: %v", err)
	}
	if derived.Classification != identity.ClassConfidential {
		t.Errorf("derived classification should be confidential (from parent), got %s", derived.Classification)
	}
}

func TestTransferBlocked_ConfidentialToPublic(t *testing.T) {
	store := provenance.NewStore(1000)
	obj, _ := store.Register("ctx-1", identity.ClassConfidential, "read", nil, []byte("secret doc"), time.Hour, 1)
	err := store.EvaluateTransfer(obj.ID, "ctx-1", "public")
	if err == nil {
		t.Error("expected EvaluateTransfer to deny confidential->public, got nil")
	}
}

func TestTransferAllowed_PublicToPublic(t *testing.T) {
	store := provenance.NewStore(1000)
	obj, _ := store.Register("ctx-1", identity.ClassPublic, "read", nil, []byte("public doc"), time.Hour, 1)
	err := store.EvaluateTransfer(obj.ID, "ctx-1", "public")
	if err != nil {
		t.Errorf("expected public->public transfer to be allowed, got %v", err)
	}
}

func TestHandleExpiry(t *testing.T) {
	store := provenance.NewStore(1000)
	obj, _ := store.Register("ctx-1", identity.ClassPublic, "read", nil, []byte("temp"), 1*time.Millisecond, 1)
	time.Sleep(10 * time.Millisecond)
	_, err := store.Resolve(obj.ID, "ctx-1")
	if err == nil {
		t.Error("expected expired handle resolution to fail, got nil")
	}
}

func TestSecretNonExportable(t *testing.T) {
	store := provenance.NewStore(1000)
	obj, _ := store.Register("ctx-1", identity.ClassSecret, "vault", nil, []byte("secret-cred"), time.Hour, 1)
	err := store.EvaluateTransfer(obj.ID, "ctx-1", "public")
	if err == nil {
		t.Error("secret objects must never be exportable")
	}
}

func TestTrustedTransformRedactionDoesNotDeclassify(t *testing.T) {
	store := provenance.NewStore(1000)
	conf, _ := store.Register("ctx-1", identity.ClassConfidential, "source", nil, []byte("classified payload"), time.Hour, 1)

	// Perform REDACTION transformation
	redacted, err := store.Transform([]string{conf.ID}, provenance.TransformRedact, "ctx-1", []byte("[REDACTED]"), time.Hour, 1)
	if err != nil {
		t.Fatalf("Transform: %v", err)
	}

	// Invariant: Redaction alone NEVER lowers classification!
	if redacted.Classification != identity.ClassConfidential {
		t.Fatalf("SECURITY VIOLATION: redaction lowered classification to %v, expected confidential", redacted.Classification)
	}

	// Attempt to export redacted object to public sink must still be DENIED
	err = store.EvaluateTransfer(redacted.ID, "ctx-1", "public")
	if err == nil {
		t.Fatal("SECURITY VIOLATION: redacted object was permitted to export to public destination")
	}
}

func TestCallerBooleanCannotAuthorizeDeclassification(t *testing.T) {
	store := provenance.NewStore(1000)
	conf, _ := store.Register("ctx-1", identity.ClassConfidential, "source", nil, []byte("confidential report"), time.Hour, 1)

	// 1. Unauthorized declassification attempt (policyAllowed = false) must FAIL CLOSED
	_, err := store.Declassify(conf.ID, "ctx-1", identity.ClassPublic, "Agent says it's ok", false, 1)
	if err == nil {
		t.Fatal("SECURITY VIOLATION: unauthorized declassification succeeded without policy permission")
	}

	// A fabricated boolean and human-sounding text must not authorize a
	// downgrade without a real policy/destination/human-evidence verifier.
	declass, err := store.Declassify(conf.ID, "ctx-1", identity.ClassPublic, "Approved by Security Reviewer Alice ticket SEC-404", true, 1)
	if err == nil || declass != nil {
		t.Fatal("caller assertion authorized declassification without verified evidence")
	}
}

func TestLineageGraphAncestors(t *testing.T) {
	store := provenance.NewStore(1000)
	root, _ := store.Register("ctx-1", identity.ClassInternal, "root.doc", nil, []byte("root"), time.Hour, 1)
	mid, _ := store.Transform([]string{root.ID}, provenance.TransformFilter, "ctx-1", []byte("mid"), time.Hour, 1)
	leaf, _ := store.Transform([]string{mid.ID}, provenance.TransformProject, "ctx-1", []byte("leaf"), time.Hour, 1)

	ancestors, err := store.Ancestors(leaf.ID)
	if err != nil {
		t.Fatalf("Ancestors: %v", err)
	}
	if len(ancestors) != 3 {
		t.Errorf("expected 3 nodes in lineage graph, got %d", len(ancestors))
	}
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}
