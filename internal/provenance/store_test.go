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

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}
