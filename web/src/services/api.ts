import {
  SecurityStatus,
  SecurityEvent,
  ApprovalChallenge,
  PolicyData,
  CredentialMetadata,
  CredentialGrant,
  ExecutionAuthority,
  ProvenanceObject,
  CausalGraph,
  IncidentTrace,
} from '../types';

// Administrative material stays in memory and is cleared on reload.
localStorage.removeItem('aegis_mgmt_token');
let cachedToken = '';

export function setManagementToken(token: string) {
  cachedToken = token;
}

export function getManagementToken(): string {
  return cachedToken;
}

async function fetchWithAuth<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (cachedToken) {
    headers.set('Authorization', `Bearer ${cachedToken}`);
  }
  headers.set('Accept', 'application/json');

  const res = await fetch(url, { ...options, headers });
  if (!res.ok) {
    if (res.status === 401 || res.status === 403) {
      throw new Error(`Authentication required or invalid management token (${res.status})`);
    }
    const errText = await res.text();
    throw new Error(`API error ${res.status}: ${errText}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getMCPInventory: () => fetchWithAuth<{ servers: Array<{ name: string; workspace_id: string; schema_fingerprint: string; transport: string; isolation_requirement: string; tool_manifest: Array<{ name: string }> }>; providers: Array<{ name: string; tool: string; origin: string }> }>('/api/v1/mcp'),
  getGraph: () => fetchWithAuth<CausalGraph>('/api/v1/graph'),
  getIncident: (id: string) => fetchWithAuth<IncidentTrace>(`/api/v1/incident/${encodeURIComponent(id)}`),
  getHealth: () => fetchWithAuth<{ status: string; time: string }>('/api/v1/health'),
  getStatus: () => fetchWithAuth<SecurityStatus>('/api/v1/status'),
  getEvents: (eventType?: string, principal?: string) => {
    const params = new URLSearchParams();
    if (eventType) params.set('event_type', eventType);
    if (principal) params.set('principal', principal);
    const query = params.toString() ? `?${params.toString()}` : '';
    return fetchWithAuth<{ events: SecurityEvent[]; count: number }>(`/api/v1/events${query}`);
  },
  getPolicies: () => fetchWithAuth<PolicyData>('/api/v1/policies'),
  replayPolicy: (yaml: string) => fetchWithAuth<ReplayReport>('/api/v1/replay', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ yaml }),
  }),
  validatePolicy: (yamlStr: string) =>
    fetchWithAuth<{ valid: boolean; error?: string }>('/api/v1/policies/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ yaml: yamlStr }),
    }),
  getApprovals: () => fetchWithAuth<{ approvals: ApprovalChallenge[]; count: number }>('/api/v1/approvals'),
  approveChallenge: (id: string) =>
    fetchWithAuth<{ status: string; challenge_id: string }>(`/api/v1/approvals/${id}/approve`, {
      method: 'POST',
    }),
  denyChallenge: (id: string) =>
    fetchWithAuth<{ status: string; challenge_id: string }>(`/api/v1/approvals/${id}/deny`, {
      method: 'POST',
    }),
  getProvenance: (id: string) =>
    fetchWithAuth<{ objects: ProvenanceObject[]; count: number }>(`/api/v1/provenance/${id}`),
  getVaultMetadata: () =>
    fetchWithAuth<{ credentials: CredentialMetadata[]; count: number; note: string;storage:string }>('/api/v1/vault'),
  getExecutionAuthorities: () => fetchWithAuth<{authorities:ExecutionAuthority[];note:string}>('/api/v1/agentvault/authorities'),
  getCredentialGrants: () => fetchWithAuth<{grants:CredentialGrant[];note:string}>('/api/v1/agentvault/grants'),
  revokeCredentialGrant: (grant_id:string) => fetchWithAuth<{status:string}>('/api/v1/agentvault/grants/revoke',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({grant_id})}),
};

export interface ReplayReport {
  total_events: number;
  unchanged: number;
  denied_to_allowed: number;
  allowed_to_denied: number;
  indeterminate: number;
  proposed_version: number;
  diffs: Array<{ event_id: number; classification: string; proposed_code: string }>;
}
