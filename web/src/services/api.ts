import {
  SecurityStatus,
  SecurityEvent,
  ApprovalChallenge,
  PolicyData,
  CredentialMetadata,
  ProvenanceObject,
} from '../types';

let cachedToken: string = localStorage.getItem('aegis_mgmt_token') || '';

export function setManagementToken(token: string) {
  cachedToken = token;
  localStorage.setItem('aegis_mgmt_token', token);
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
    fetchWithAuth<{ credentials: CredentialMetadata[]; count: number; note: string }>('/api/v1/vault'),
};
