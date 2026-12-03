export interface SecurityStatus {
  mode: string;
  policy_version: number;
  policy_loaded: string;
  docker: boolean;
  wsl: boolean;
  enforce_ready: boolean;
  objects: number;
  version: string;
  platform: string;
  synthetic_demo: boolean;
  vault_storage: string;
  management_port: number;
  audit_available: boolean;
  worker_isolation: string;
}

export type ProtectionBoundary = 'BOUNDARY_A_GATEWAY' | 'BOUNDARY_B_BROKER' | 'BOUNDARY_C_CONTAINER' | 'BOUNDARY_D_HOST';

export interface SecurityEvent {
  id: number;
  timestamp: string;
  event_type: string;
  principal: string;
  context_id: string;
  tool?: string;
  action?: string;
  resource?: string;
  provider?: string;
  decision?: string;
  decision_code?: string;
  redacted_reason?: string;
  provenance_ref?: string;
  approval_ref?: string;
  policy_version?: number;
  execution_mode?: string;
  latency_ms?: number;
  prev_hash: string;
  event_hash: string;
  allowed: boolean;
  protection_boundary?: ProtectionBoundary;
}

export interface ApprovalChallenge {
  id: string;
  nonce: string;
  binding_digest: string;
  status: 'pending' | 'approved' | 'denied' | 'expired' | 'consumed';
  created_at: string;
  expires_at: string;
  principal: string;
  context_id: string;
  tool: string;
  provider: string;
  action: string;
  resource: string;
  canon_args: string;
  object_ids: string[];
  policy_version: number;
  capability_id: string;
  credential_alias?: string;
  credential_version?: number;
}

export interface CausalNode {
  id: string; type: string; label: string; timestamp: string;
  workspace_id?: string;
  metadata?: { code?: string; reason?: string; allowed?: boolean; execution_state?: string; transmission_confirmed?: boolean; credential_access_confirmed?: boolean; processing_latency_ms?: number; tool?: string; principal?: string; provider?: string; action?: string; requested_destination?: string; classification?: string; argument_bytes?: number };
}
export interface CausalEdge { from: string; to: string; relation: string; type: 'CAUSAL' | 'INFERRED'; operation_id?: string }
export interface CausalGraph { nodes: CausalNode[]; edges: CausalEdge[] }
export interface IncidentTrace {
  operation_id: string; original_data_source: string; requested_destination: string;
  violated_policy: string; explanation: string; credential_accessed: boolean; request_transmitted: boolean;
}

export interface CapabilityRule {
  id: string;
  principal: string;
  provider: string;
  actions: string[];
  resources: string[];
  classification?: string;
  requests_per_minute?: number;
  requires_approval?: boolean;
}

export interface FlowRule {
  source_classification: string;
  destination_classification: string;
  allowed: boolean;
  requires_approval?: boolean;
}

export interface PolicyData {
  version: number;
  loaded_at: string;
  caps: CapabilityRule[];
  denies: Array<{
    principal: string;
    provider: string;
    actions: string[];
    resources: string[];
    reason?: string;
  }>;
  flow_rules: FlowRule[];
}

export interface CredentialMetadata {
	grant_policy_version?:number;
	capability_id?:string;
	principal?:string;
	tool?:string;
	grant_id?:string;
	max_uses:number;
	version: number;
	workspace_id?: string;
	origin?: string;
	authority_expires_at?: string;
	revoked: boolean;
	resources?: string[];
  alias: string;
  provider: string;
  scope: string;
  created_at: string;
  last_used_at?: string;
  rotation_status: string;
  available: boolean;
}

export interface CredentialGrant extends CredentialMetadata {used:number;remaining:number|null;active:boolean}

export interface ExecutionAuthority {
	grant_id?:string;
	parent_operation_id?:string;
	capability_id?:string;
  execution_id: string; principal: string; workspace_id: string;
  credential_alias?: string; credential_version: number; policy_version: number;
  provider: string; action: string; resource: string; origin: string;
  expires_at: string; outcome: string; remaining_uses: number;
}

export interface ProvenanceObject {
  id: string;
  context_id: string;
  classification: number;
  source: string;
  parents: string[];
  content_hash: string;
  created_at: string;
  expires_at: string;
  policy_version: number;
  transformation: string;
  lineage_verified: boolean;
}
