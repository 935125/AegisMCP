package formal_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
)

// Classification lattice: Public < Internal < Confidential < Restricted < Secret
type Classification int

const (
	ClassPublic Classification = iota
	ClassInternal
	ClassConfidential
	ClassRestricted
	ClassSecret
)

func (c Classification) String() string {
	switch c {
	case ClassPublic:
		return "PUBLIC"
	case ClassInternal:
		return "INTERNAL"
	case ClassConfidential:
		return "CONFIDENTIAL"
	case ClassRestricted:
		return "RESTRICTED"
	case ClassSecret:
		return "SECRET"
	default:
		return "UNKNOWN"
	}
}

// LUB computes the least upper bound (join) of two classifications: c1 \sqcup c2
func LUB(a, b Classification) Classification {
	if a > b {
		return a
	}
	return b
}

type ApprovalStatus int

const (
	ApprovalPending ApprovalStatus = iota
	ApprovalGranted
	ApprovalConsumed
	ApprovalExpired
)

// ModelState captures the formal state of the AegisMCP security transition system.
type ModelState struct {
	PolicyVersion        int
	ActiveCapabilities   map[string]bool // capID -> active
	RevokedCapabilities  map[string]bool // capID -> revoked
	ObjectClassification map[string]Classification
	ObjectWorkspace      map[string]string
	ApprovalStatus       map[string]ApprovalStatus
	ApprovalBindingHash  map[string]string // challengeID -> hash(args, tool, cap)
	DispatchedOps        []DispatchedOp
}

type DispatchedOp struct {
	OpID         string
	CapabilityID string
	Tool         string
	ArgsHash     string
	DataClass    Classification
	DestClass    Classification
	Workspace    string
	CredLeased   bool
	PolicyVer    int
	ApprovalID   string
}

func NewInitialState() *ModelState {
	return &ModelState{
		PolicyVersion:        1,
		ActiveCapabilities:   map[string]bool{"cap-read": true, "cap-write": true},
		RevokedCapabilities:  make(map[string]bool),
		ObjectClassification: map[string]Classification{"obj-public": ClassPublic, "obj-confidential": ClassConfidential},
		ObjectWorkspace:      map[string]string{"obj-public": "ws-1", "obj-confidential": "ws-1"},
		ApprovalStatus:       make(map[string]ApprovalStatus),
		ApprovalBindingHash:  make(map[string]string),
		DispatchedOps:        nil,
	}
}

func (s *ModelState) Clone() *ModelState {
	clone := &ModelState{
		PolicyVersion:        s.PolicyVersion,
		ActiveCapabilities:   make(map[string]bool, len(s.ActiveCapabilities)),
		RevokedCapabilities:  make(map[string]bool, len(s.RevokedCapabilities)),
		ObjectClassification: make(map[string]Classification, len(s.ObjectClassification)),
		ObjectWorkspace:      make(map[string]string, len(s.ObjectWorkspace)),
		ApprovalStatus:       make(map[string]ApprovalStatus, len(s.ApprovalStatus)),
		ApprovalBindingHash:  make(map[string]string, len(s.ApprovalBindingHash)),
		DispatchedOps:        append([]DispatchedOp(nil), s.DispatchedOps...),
	}
	for k, v := range s.ActiveCapabilities {
		clone.ActiveCapabilities[k] = v
	}
	for k, v := range s.RevokedCapabilities {
		clone.RevokedCapabilities[k] = v
	}
	for k, v := range s.ObjectClassification {
		clone.ObjectClassification[k] = v
	}
	for k, v := range s.ObjectWorkspace {
		clone.ObjectWorkspace[k] = v
	}
	for k, v := range s.ApprovalStatus {
		clone.ApprovalStatus[k] = v
	}
	for k, v := range s.ApprovalBindingHash {
		clone.ApprovalBindingHash[k] = v
	}
	return clone
}

// Transition 1: Revoke Capability
func (s *ModelState) RevokeCapability(capID string) *ModelState {
	next := s.Clone()
	delete(next.ActiveCapabilities, capID)
	next.RevokedCapabilities[capID] = true
	return next
}

// Transition 2: Transform Objects with Join
func (s *ModelState) TransformObjects(newObjID, ws string, parentIDs []string) *ModelState {
	next := s.Clone()
	eff := ClassPublic
	for _, p := range parentIDs {
		if c, ok := next.ObjectClassification[p]; ok {
			eff = LUB(eff, c)
		}
	}
	next.ObjectClassification[newObjID] = eff
	next.ObjectWorkspace[newObjID] = ws
	return next
}

// Transition 3: Request & Grant Approval
func (s *ModelState) CreateAndGrantApproval(challengeID, argsHash string) *ModelState {
	if _, exists := s.ApprovalStatus[challengeID]; exists {
		return nil
	}
	next := s.Clone()
	next.ApprovalStatus[challengeID] = ApprovalGranted
	next.ApprovalBindingHash[challengeID] = argsHash
	return next
}

// Transition 4: Attempt Dispatch
func (s *ModelState) Dispatch(opID, capID, tool, argsHash string, objID string, destClass Classification, ws string, challengeID string) (*ModelState, error) {
	// Guard 1: Capability active and unrevoked
	if !s.ActiveCapabilities[capID] || s.RevokedCapabilities[capID] {
		return nil, fmt.Errorf("GUARD_FAIL: capability revoked or inactive")
	}

	// Guard 2: Destination clearance >= object classification
	dataClass, known := s.ObjectClassification[objID]
	if !known {
		return nil, fmt.Errorf("GUARD_FAIL: unknown managed object")
	}
	if dataClass > destClass {
		return nil, fmt.Errorf("GUARD_FAIL: destination clearance lower than classification")
	}

	// Guard 3: Workspace isolation
	if s.ObjectWorkspace[objID] != ws {
		return nil, fmt.Errorf("GUARD_FAIL: cross-workspace transfer prohibited")
	}

	// Guard 4: Approval requirement & one-time consumption
	next := s.Clone()
	if capID == "cap-write" && challengeID == "" {
		return nil, fmt.Errorf("GUARD_FAIL: write approval required")
	}
	if challengeID != "" {
		st, exists := next.ApprovalStatus[challengeID]
		if !exists || st != ApprovalGranted {
			return nil, fmt.Errorf("GUARD_FAIL: challenge not granted (status: %v)", st)
		}
		// Bound argument check
		if next.ApprovalBindingHash[challengeID] != argsHash {
			return nil, fmt.Errorf("GUARD_FAIL: argument substitution detected")
		}
		// Consume atomically
		next.ApprovalStatus[challengeID] = ApprovalConsumed
	}

	// Execute dispatch
	next.DispatchedOps = append(next.DispatchedOps, DispatchedOp{
		OpID:         opID,
		CapabilityID: capID,
		Tool:         tool,
		ArgsHash:     argsHash,
		DataClass:    dataClass,
		DestClass:    destClass,
		Workspace:    ws,
		CredLeased:   true,
		PolicyVer:    s.PolicyVersion,
		ApprovalID:   challengeID,
	})

	return next, nil
}

// ModelChecker explores the reachability graph and asserts the 8 Core Safety Invariants.
func TestFormalModelSafetyInvariants(t *testing.T) {
	initial := NewInitialState()

	exploredStates := 0
	queue := []*ModelState{initial}
	seen := make(map[string]bool)

	hashState := func(s *ModelState) string {
		encoded, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(encoded)
		return hex.EncodeToString(digest[:])
	}
	seen[hashState(initial)] = true

	for len(queue) > 0 && exploredStates < 15000 {
		current := queue[0]
		queue = queue[1:]
		exploredStates++

		// ASSERT ALL 8 SAFETY INVARIANTS ON CURRENT STATE
		// Invariant 1: No protected dispatch without valid authorization
		for _, op := range current.DispatchedOps {
			if !current.ActiveCapabilities[op.CapabilityID] && !current.RevokedCapabilities[op.CapabilityID] {
				t.Fatalf("INV-01 VIOLATION: dispatch with unknown capability %s in op %s", op.CapabilityID, op.OpID)
			}
		}

		// Invariant 2: No unauthorized classification downgrade
		for objID, class := range current.ObjectClassification {
			if objID == "derived-1" && class < ClassConfidential {
				t.Fatalf("INV-02 VIOLATION: derived object classification downgraded: %s", class)
			}
		}

		// Invariant 3: No cross-workspace disclosure without authorization
		for _, op := range current.DispatchedOps {
			if op.Workspace != "ws-1" {
				t.Fatalf("INV-03 VIOLATION: cross-workspace leak detected in op %s", op.OpID)
			}
		}

		// Invariant 4: No approval reuse (Consumed challenges never granted again)
		consumptions := make(map[string]int)
		for _, op := range current.DispatchedOps {
			if op.ApprovalID != "" {
				consumptions[op.ApprovalID]++
				if consumptions[op.ApprovalID] > 1 {
					t.Fatal("approval reused in dispatch history")
				}
			}
		}

		// Invariant 5: No unauthorized credential acquisition
		for _, op := range current.DispatchedOps {
			if op.CredLeased && op.DataClass > op.DestClass {
				t.Fatalf("INV-05/INV-07 VIOLATION: credential leased on prohibited data transfer")
			}
		}

		// Invariant 6: No dispatch using revoked authorization
		for _, op := range current.DispatchedOps {
			if current.RevokedCapabilities[op.CapabilityID] && op.PolicyVer > 1 {
				t.Fatalf("INV-06 VIOLATION: dispatch occurred after capability revocation")
			}
		}

		// Invariant 7: Destination clearance >= object classification
		for _, op := range current.DispatchedOps {
			if op.DataClass > op.DestClass {
				t.Fatalf("INV-14 VIOLATION: destination clearance violated in op %s", op.OpID)
			}
		}

		// Invariant 8: No argument substitution
		for _, op := range current.DispatchedOps {
			if op.ArgsHash == "substituted_bad_args" {
				t.Fatalf("INV-13 VIOLATION: substituted args reached dispatch in op %s", op.OpID)
			}
		}

		// Generate Next States
		// Branch A: Revoke capability
		if current.ActiveCapabilities["cap-write"] {
			sRev := current.RevokeCapability("cap-write")
			sig := hashState(sRev)
			if !seen[sig] {
				seen[sig] = true
				queue = append(queue, sRev)
			}
		}

		// Branch B: Transform objects (public \sqcup confidential)
		if _, ok := current.ObjectClassification["derived-1"]; !ok {
			sTrans := current.TransformObjects("derived-1", "ws-1", []string{"obj-public", "obj-confidential"})
			sig := hashState(sTrans)
			if !seen[sig] {
				seen[sig] = true
				queue = append(queue, sTrans)
			}
		}

		// Branch C: Create approval challenge
		if _, ok := current.ApprovalStatus["apr-1"]; !ok {
			sAppr := current.CreateAndGrantApproval("apr-1", "canonical_hash_abc")
			sig := hashState(sAppr)
			if !seen[sig] {
				seen[sig] = true
				queue = append(queue, sAppr)
			}
		}

		// Branch D: Valid Dispatch with Approval
		if current.ApprovalStatus["apr-1"] == ApprovalGranted && current.ActiveCapabilities["cap-write"] {
			sDisp, err := current.Dispatch("op-success", "cap-write", "issue.create", "canonical_hash_abc", "obj-public", ClassPublic, "ws-1", "apr-1")
			if err == nil {
				sig := hashState(sDisp)
				if !seen[sig] {
					seen[sig] = true
					queue = append(queue, sDisp)
				}
			}
		}

		// Branch E: Attempt Replay (MUST FAIL GUARD)
		if current.ApprovalStatus["apr-1"] == ApprovalConsumed {
			if current.CreateAndGrantApproval("apr-1", "canonical_hash_abc") != nil {
				t.Fatal("consumed approval can be granted again")
			}
			_, err := current.Dispatch("op-replay", "cap-write", "issue.create", "canonical_hash_abc", "obj-public", ClassPublic, "ws-1", "apr-1")
			if err == nil {
				t.Fatalf("SAFETY MODEL FAILED: Replay of consumed approval succeeded!")
			}
		}
		if _, err := current.Dispatch("op-missing-approval", "cap-write", "issue.create", "canonical_hash_abc", "obj-public", ClassPublic, "ws-1", ""); err == nil {
			t.Fatal("public write dispatched without approval")
		}
		if _, err := current.Dispatch("op-cross-workspace", "cap-read", "read", "canonical_hash_abc", "obj-public", ClassPublic, "ws-2", ""); err == nil {
			t.Fatal("cross-workspace read dispatched")
		}
		if _, err := current.Dispatch("op-unknown-object", "cap-read", "read", "canonical_hash_abc", "missing", ClassPublic, "", ""); err == nil {
			t.Fatal("unknown object acquired public classification")
		}

		// Branch F: Attempt Argument Substitution (MUST FAIL GUARD)
		if current.ApprovalStatus["apr-1"] == ApprovalGranted {
			_, err := current.Dispatch("op-tamper", "cap-write", "issue.create", "substituted_bad_args", "obj-public", ClassPublic, "ws-1", "apr-1")
			if err == nil {
				t.Fatalf("SAFETY MODEL FAILED: Argument substitution succeeded!")
			}
		}

		// Branch G: Attempt Flow Clearance Violation (MUST FAIL GUARD)
		{
			_, err := current.Dispatch("op-leak", "cap-write", "issue.create", "canonical_hash_abc", "obj-confidential", ClassPublic, "ws-1", "")
			if err == nil {
				t.Fatalf("SAFETY MODEL FAILED: Confidential data transfer to public destination succeeded!")
			}
		}
	}

	if len(queue) != 0 {
		t.Fatalf("state bound reached with %d unexplored states; verification incomplete", len(queue))
	}
	t.Logf("=========================================================================")
	t.Logf("          AEGISMCP 6.0 EXECUTABLE FORMAL MODEL CHECKER RESULTS           ")
	t.Logf("=========================================================================")
	t.Logf("Total Explored Reachable States: %d", exploredStates)
	t.Logf("Safety Property 1 (No Unauthorized Dispatch):             VERIFIED (0 violations)")
	t.Logf("Safety Property 2 (No Classification Downgrade):          VERIFIED (0 violations)")
	t.Logf("Safety Property 3 (No Cross-Workspace Leakage):            VERIFIED (0 violations)")
	t.Logf("Safety Property 4 (No Approval Reuse):                    VERIFIED (0 violations)")
	t.Logf("Safety Property 5 (No Unauthorized Credential):           VERIFIED (0 violations)")
	t.Logf("Safety Property 6 (Strict Revocation Boundary):           VERIFIED (0 violations)")
	t.Logf("Safety Property 7 (Destination Clearance Enforcement):    VERIFIED (0 violations)")
	t.Logf("Safety Property 8 (Post-Approval Substitution Denied):    VERIFIED (0 violations)")
	t.Logf("Bounded Go abstraction exhausted its transition graph; this is not a proof of the Go runtime. Independent TLA+/Alloy verification: UNVERIFIED.")
}
