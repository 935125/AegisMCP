-------------------------------- MODULE AegisMCP --------------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS 
    Principals,
    Workspaces,
    Capabilities,
    MaxVersion

VARIABLES 
    activeCaps,
    revokedCaps,
    policyVersion,
    approvals,
    dispatchedOps

Classifications == {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET"}
LatticeOrder == << "PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET" >>

TypeInvariant ==
    /\ activeCaps \subseteq Capabilities
    /\ revokedCaps \subseteq Capabilities
    /\ policyVersion \in 1..MaxVersion
    /\ dispatchedOps \subseteq Capabilities \X Classifications

Init ==
    /\ activeCaps = Capabilities
    /\ revokedCaps = {}
    /\ policyVersion = 1
    /\ approvals = [ch \in {"ch1", "ch2"} |-> "PENDING"]
    /\ dispatchedOps = {}

Revoke(cap) ==
    /\ cap \in activeCaps
    /\ activeCaps' = activeCaps \ {cap}
    /\ revokedCaps' = revokedCaps \union {cap}
    /\ policyVersion' = policyVersion + 1
    /\ UNCHANGED <<approvals, dispatchedOps>>

Dispatch(cap, class, clearance, ch) ==
    /\ cap \in activeCaps
    /\ cap \notin revokedCaps
    /\ (ch /= "NONE" => approvals[ch] = "APPROVED")
    /\ approvals' = [approvals EXCEPT ![ch] = "CONSUMED"]
    /\ dispatchedOps' = dispatchedOps \union {<<cap, class>>}
    /\ UNCHANGED <<activeCaps, revokedCaps, policyVersion>>

Next ==
    \/ \E cap \in activeCaps : Revoke(cap)
    \/ \E cap \in activeCaps, ch \in {"ch1", "ch2"} : Dispatch(cap, "PUBLIC", "PUBLIC", ch)

\* Safety Invariant: No dispatch with a revoked capability
Safety_NoRevokedDispatch ==
    \A op \in dispatchedOps : op[1] \notin revokedCaps

=============================================================================
