export interface SecurityStatus {
  mode: string;
  policy_version: number;
  policy_loaded: string;
  docker: boolean;
  wsl: boolean;
  enforce_ready: boolean;
  objects: number;
}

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
  alias: string;
  provider: string;
  scope: string;
  created_at: string;
  last_used_at?: string;
  rotation_status: string;
  available: boolean;
}

export interface ProvenanceObject {
  ID: string;
  ContextID: string;
  Classification: number;
  Source: string;
  Parents: string[];
  ContentHash: string;
  CreatedAt: string;
  ExpiresAt: string;
  PolicyVersion: number;
}
