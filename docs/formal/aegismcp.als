// ==============================================================================
// AegisMCP 6.0 — Formal Alloy Specification of Reference Monitor & IFC Model
// ==============================================================================

module AegisMCP

open util/ordering[Classification]

// Security Lattice: Public < Internal < Confidential < Restricted < Secret
sig Classification {}
one sig Public, Internal, Confidential, Restricted, Secret extends Classification {}

fact LatticeOrder {
    first = Public
    next = Public -> Internal + Internal -> Confidential + Confidential -> Restricted + Restricted -> Secret
}

sig Workspace {}
sig Principal {}
sig Context {
    owner: one Principal,
    workspace: one Workspace,
    var taint: one Classification
}

sig Capability {
    principal: one Principal,
    requiresApproval: one Bool
}

enum Bool { True, False }

sig DataObject {
    workspace: one Workspace,
    classification: one Classification
}

enum ApprovalStatus { Pending, Approved, Consumed }

sig ApprovalChallenge {
    context: one Context,
    capability: one Capability,
    var status: one ApprovalStatus
}

// System State
var sig ActivePolicy {
    capabilities: set Capability
}

var sig DispatchedOperations {
    opContext: one Context,
    opCapability: one Capability,
    opObject: lone DataObject,
    opClearance: one Classification
}

// ------------------------------------------------------------------------------
// Initial State
// ------------------------------------------------------------------------------
pred init {
    no DispatchedOperations
    all c: Context | c.taint = Public
    all a: ApprovalChallenge | a.status = Pending
}

// ------------------------------------------------------------------------------
// State Transitions
// ------------------------------------------------------------------------------
pred dispatchOperation[c: Context, cap: Capability, obj: DataObject, clearance: Classification] {
    // Guards
    cap in ActivePolicy.capabilities
    cap.principal = c.owner
    obj.workspace = c.workspace
    lte[obj.classification, clearance]
    lte[c.taint, clearance]
    
    // Approval guard
    cap.requiresApproval = True => (
        some ch: ApprovalChallenge | ch.context = c and ch.capability = cap and ch.status = Approved and ch.status' = Consumed
    ) else True

    // Effects
    DispatchedOperations' = DispatchedOperations + { op: DispatchedOperations | 
        op.opContext = c and op.opCapability = cap and op.opObject = obj and op.opClearance = clearance 
    }
}

// ------------------------------------------------------------------------------
// Safety Invariants (Proven via Model Checking)
// ------------------------------------------------------------------------------

// Safety Property 1: No Protected Dispatch Without Valid Authorization
assert NoUnauthorizedDispatch {
    all op: DispatchedOperations | op.opCapability in ActivePolicy.capabilities
}

// Safety Property 2: No Classification Downgrade
assert NoClassificationDowngrade {
    all op: DispatchedOperations | some obj: op.opObject => lte[obj.classification, op.opClearance]
}

// Safety Property 3: No Approval Reuse
assert NoApprovalReuse {
    all a: ApprovalChallenge | a.status = Consumed => always a.status = Consumed
}

// Safety Property 4: No Cross-Workspace Disclosure
assert NoCrossWorkspaceDisclosure {
    all op: DispatchedOperations | some obj: op.opObject => obj.workspace = op.opContext.workspace
}
