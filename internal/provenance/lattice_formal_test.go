package provenance_test

import (
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/provenance"
)

// allClasses returns the complete element universe of the classification lattice L.
func allClasses() []identity.Classification {
	return []identity.Classification{
		identity.ClassPublic,
		identity.ClassInternal,
		identity.ClassConfidential,
		identity.ClassRestricted,
		identity.ClassSecret,
	}
}

// leq tests the partial order <= (is lower or equal sensitivity).
func leq(a, b identity.Classification) bool {
	return a <= b
}

func TestLatticePartialOrderAxioms(t *testing.T) {
	classes := allClasses()

	// 1. Reflexivity: forall a in L: a <= a
	for _, a := range classes {
		if !leq(a, a) {
			t.Fatalf("Reflexivity failed for %v", a)
		}
	}

	// 2. Antisymmetry: forall a, b in L: (a <= b and b <= a) => a == b
	for _, a := range classes {
		for _, b := range classes {
			if leq(a, b) && leq(b, a) && a != b {
				t.Fatalf("Antisymmetry failed for %v and %v", a, b)
			}
		}
	}

	// 3. Transitivity: forall a, b, c in L: (a <= b and b <= c) => a <= c
	for _, a := range classes {
		for _, b := range classes {
			for _, c := range classes {
				if leq(a, b) && leq(b, c) && !leq(a, c) {
					t.Fatalf("Transitivity failed for %v <= %v <= %v", a, b, c)
				}
			}
		}
	}
}

func TestLatticeBoundedSemilatticeInvariants(t *testing.T) {
	classes := allClasses()
	bot := identity.ClassPublic
	top := identity.ClassSecret

	for _, a := range classes {
		// Idempotence: a |_| a = a
		if join := identity.Join(a, a); join != a {
			t.Fatalf("Idempotence failed: %v |_| %v = %v (expected %v)", a, a, join, a)
		}

		// Bottom element identity: a |_| bot = a
		if join := identity.Join(a, bot); join != a {
			t.Fatalf("Bottom identity failed: %v |_| bot = %v (expected %v)", a, join, a)
		}

		// Top element dominance: a |_| top = top
		if join := identity.Join(a, top); join != top {
			t.Fatalf("Top dominance failed: %v |_| top = %v (expected %v)", a, join, top)
		}

		for _, b := range classes {
			joinAB := identity.Join(a, b)

			// Commutativity: a |_| b = b |_| a
			joinBA := identity.Join(b, a)
			if joinAB != joinBA {
				t.Fatalf("Commutativity failed: %v |_| %v = %v, but %v |_| %v = %v", a, b, joinAB, b, a, joinBA)
			}

			// Monotonicity: a <= a |_| b and b <= a |_| b
			if !leq(a, joinAB) {
				t.Fatalf("Monotonicity failed for left operand: %v not <= %v", a, joinAB)
			}
			if !leq(b, joinAB) {
				t.Fatalf("Monotonicity failed for right operand: %v not <= %v", b, joinAB)
			}

			// Least Upper Bound: if a <= c and b <= c then (a |_| b) <= c
			for _, c := range classes {
				if leq(a, c) && leq(b, c) {
					if !leq(joinAB, c) {
						t.Fatalf("Least upper bound failed: %v and %v <= %v, but join %v not <= %v", a, b, c, joinAB, c)
					}
				}

				// Associativity: (a |_| b) |_| c = a |_| (b |_| c)
				leftAssoc := identity.Join(joinAB, c)
				rightAssoc := identity.Join(a, identity.Join(b, c))
				if leftAssoc != rightAssoc {
					t.Fatalf("Associativity failed: (%v |_| %v) |_| %v = %v != %v", a, b, c, leftAssoc, rightAssoc)
				}
			}
		}
	}
}

func TestDAGLineageMonotonicityUnderTransformations(t *testing.T) {
	s := provenance.NewStore(1000)
	ctxID := "context-monotonicity-test"

	transforms := []provenance.TransformationType{
		provenance.TransformRedact,
		provenance.TransformSummarize,
		provenance.TransformConcat,
		provenance.TransformFilter,
	}

	classes := []identity.Classification{
		identity.ClassPublic,
		identity.ClassInternal,
		identity.ClassConfidential,
		identity.ClassRestricted,
	}

	for _, c1 := range classes {
		for _, c2 := range classes {
			for _, tf := range transforms {
				obj1, err := s.Register(ctxID, c1, "src1", nil, []byte("data1"), time.Hour, 1)
				if err != nil {
					t.Fatalf("Register obj1: %v", err)
				}
				obj2, err := s.Register(ctxID, c2, "src2", nil, []byte("data2"), time.Hour, 1)
				if err != nil {
					t.Fatalf("Register obj2: %v", err)
				}

				expectedClass := identity.Join(c1, c2)
				derived, err := s.Transform([]string{obj1.ID, obj2.ID}, tf, ctxID, []byte("transformed"), time.Hour, 1)
				if err != nil {
					t.Fatalf("Transform (%s): %v", tf, err)
				}

				if derived.Classification != expectedClass {
					t.Fatalf("Transformation (%s) violated lattice join: parents (%v, %v) yielded %v, want %v",
						tf, c1, c2, derived.Classification, expectedClass)
				}

				// Ensure transfer to a sink lower than expectedClass is strictly forbidden
				if expectedClass > identity.ClassPublic {
					if err := s.EvaluateTransfer(derived.ID, ctxID, "public"); err == nil {
						t.Fatalf("FAIL-OPEN: derived object (%v) allowed transfer to public sink", derived.Classification)
					}
				}
			}
		}
	}
}

func TestWorkspaceCrossTaintIsolationInvariant(t *testing.T) {
	wsMgr := provenance.NewWorkspaceManager()

	ws1 := "d:/WorkspaceAlpha"
	ws2 := "d:/WorkspaceBeta"

	// Register workspace boundaries
	err := wsMgr.RegisterWorkspace(&provenance.WorkspaceBoundary{
		ID:                  ws1,
		RootPath:            ws1,
		AllowedDestinations: []string{"internal.api.company.com"},
		MaxClassification:   identity.ClassRestricted,
		AllowCrossWorkspace: false, // strictly isolated
	})
	if err != nil {
		t.Fatalf("Register workspace ws1: %v", err)
	}

	err = wsMgr.RegisterWorkspace(&provenance.WorkspaceBoundary{
		ID:                  ws2,
		RootPath:            ws2,
		AllowedDestinations: []string{"public.github.com"},
		MaxClassification:   identity.ClassPublic,
		AllowCrossWorkspace: false, // strictly isolated
	})
	if err != nil {
		t.Fatalf("Register workspace ws2: %v", err)
	}

	// 1. Cross-workspace flow is strictly prohibited
	err = wsMgr.EvaluateWorkspaceFlow(ws1, ws2)
	if err == nil {
		t.Fatal("SECURITY VIOLATION: cross-workspace flow allowed without permission")
	}

	// 2. Intra-workspace flow is permitted
	err = wsMgr.EvaluateWorkspaceFlow(ws1, ws1)
	if err != nil {
		t.Fatalf("Intra-workspace flow should be allowed: %v", err)
	}

	// 3. Destination clearance evaluation
	// ws1 allows internal.api.company.com for restricted data
	err = wsMgr.EvaluateDestinationClearance(ws1, "internal.api.company.com", identity.ClassRestricted)
	if err != nil {
		t.Errorf("ws1 should allow cleared destination: %v", err)
	}

	// ws1 rejects public.github.com for restricted data
	err = wsMgr.EvaluateDestinationClearance(ws1, "public.github.com", identity.ClassRestricted)
	if err == nil {
		t.Error("FAIL-OPEN: ws1 allowed export of Restricted data to unauthorized destination")
	}

	// ClassSecret is unconditionally non-exportable to any destination
	err = wsMgr.EvaluateDestinationClearance(ws1, "internal.api.company.com", identity.ClassSecret)
	if err == nil {
		t.Error("FAIL-OPEN: ClassSecret allowed export to external destination")
	}
}
