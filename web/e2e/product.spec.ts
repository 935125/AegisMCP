import { test, expect } from '@playwright/test';
import { spawn, execFileSync, ChildProcess } from 'node:child_process';
import { mkdtemp, readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createServer } from 'node:net';
import { createHash } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

let service: ChildProcess;
let client: Client;
let configPath: string;
let baseURL: string;
let admin: string;
let stateDir: string;
let stderr = '';
const binary = process.env.AEGIS_E2E_BINARY || resolve('../bin/aegis.exe');
const screenshots = resolve('../artifacts/verification/screenshots');
const mockVaultCredential = 'MOCK_AGENTVAULT_BROWSER_NONFUNCTIONAL';

async function startService() {
  service = spawn(binary, ['daemon', '--config', configPath], { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
  service.stderr?.on('data', data => { stderr += data.toString(); });
  for (let attempt = 0; attempt < 100; attempt++) {
    try { if ((await fetch(baseURL + '/api/v1/health')).ok) return; } catch { /* bounded startup retry */ }
    if (service.exitCode !== null) throw new Error('daemon startup failed: ' + stderr);
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error('daemon startup timeout');
}
async function stopService() {
  if (!service || service.exitCode !== null) return;
  const exited = new Promise<void>(resolve => service.once('exit', () => resolve()));
  const response = await fetch(baseURL + '/api/v1/shutdown', { method: 'POST', headers: { Authorization: 'Bearer ' + admin } });
  expect(response.status).toBe(200);
  await exited;
}
async function connectClient() {
  client = new Client({ name: 'aegis-official-sdk-e2e', version: '1.0.0' });
  await client.connect(new StdioClientTransport({ command: binary, args: ['serve', '--config', configPath], stderr: 'pipe' }));
}
async function tool(name: string, args: Record<string, unknown>) {
  const result = await client.callTool({ name, arguments: args });
  if (JSON.stringify(result).includes(mockVaultCredential)) throw new Error('MCP response exposed a protected synthetic credential');
  return result as { isError?: boolean; structuredContent?: Record<string, any>; content: Array<{ type: string; text?: string }> };
}
async function authenticate(page: import('@playwright/test').Page) {
  await page.getByRole('button', { name: 'Set Token', exact: true }).click();
  await page.getByPlaceholder('Management Token...').fill(admin);
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);
}

test.beforeAll(async () => {
  await mkdir(resolve('../artifacts/e2e-runs'), { recursive: true });
  await mkdir(screenshots, { recursive: true });
  await writeFile(resolve('../artifacts/verification/browser-binary.json'), JSON.stringify({
    binary, sha256: createHash('sha256').update(await readFile(binary)).digest('hex'),
    version: execFileSync(binary, ['version'], { windowsHide: true, timeout: 5000 }).toString().trim(),
  }, null, 2));
  stateDir = await mkdtemp(resolve('../artifacts/e2e-runs/run-'));
  const port = await new Promise<number>(resolve => { const server = createServer(); server.listen(0, '127.0.0.1', () => { const address = server.address() as { port: number }; server.close(() => resolve(address.port)); }); });
  baseURL = `http://127.0.0.1:${port}`;
  configPath = resolve(stateDir, 'aegis.yaml');
  await writeFile(configPath, `version: 1\nmode: broker\nmanagement_addr: 127.0.0.1\nmanagement_port: ${port}\ndata_dir: ${JSON.stringify(stateDir)}\ndatabase_path: ${JSON.stringify(resolve(stateDir, 'audit.db'))}\npolicy_file: ${JSON.stringify(resolve(stateDir, 'policy.yaml'))}\nmax_payload_bytes: 1048576\ndemo:\n  enabled: true\n  persist_credentials: true\n  label: SYNTHETIC\n`);
  execFileSync(binary, ['agentvault', 'set', '--config', configPath, 'mockapi-demo', 'mockapi', 'document.read,issue.create,document.publish'], { input: mockVaultCredential, windowsHide: true, timeout: 10000 });
  const encryptedIndex = await readFile(resolve(stateDir, 'vault/vault.json'), 'utf8');
  if (encryptedIndex.includes(mockVaultCredential) || !encryptedIndex.includes('encrypted_b64')) throw new Error('Synthetic credential was not stored in the protected vault');
  await startService();
  admin = (await readFile(resolve(stateDir, 'mgmt.token'), 'utf8')).trim();
  await connectClient();
});
test.afterAll(async () => {
  if (client) await client.close();
  await stopService();
  // Tokens never enter logs or screenshots; only credential-free diagnostics persist.
  expect(stderr).not.toContain(admin);
  await writeFile(resolve('../artifacts/verification/browser-daemon-stderr.txt'), stderr);
});

test('official MCP client and real dashboard complete the protected synthetic workflow', async ({ page, request }) => {
  expect((await request.get(baseURL + '/api/v1/status')).status()).toBe(401);
  await page.goto(baseURL);
  await expect(page.getByRole('alert')).toContainText('Authentication required');
  await authenticate(page);
  await expect(page.getByText('SYNTHETIC DEMONSTRATION', { exact: false })).toBeVisible();
  await page.screenshot({ path: resolve(screenshots, '01-overview.png'), fullPage: true });

  const discovery = await client.listTools();
  expect(discovery.tools.map(tool => tool.name)).toContain('database__query');
  expect(discovery.tools.map(tool => tool.name)).toContain('aegis_github');
  expect(discovery.tools.map(tool => tool.name)).not.toContain('aegis_approve');
  const publicRead = await tool('aegis_read_document', { resource: 'demo/public-document' });
  expect(publicRead.isError).not.toBe(true);
  expect(publicRead.structuredContent?.content).toBeUndefined();
  const handle = publicRead.structuredContent!.handle;
  const installGrant = await request.post(baseURL + '/api/v1/vault/authority', { headers: { Authorization: 'Bearer ' + admin }, data: { alias: 'mockapi-demo', tool: 'aegis_publish_issue', origin: 'mock://mockapi', resources: ['demo/repo'], expires_at: new Date(Date.now() + 3600000).toISOString(), max_uses: 2 } });
  expect(installGrant.status()).toBe(200);
  const pending = await tool('aegis_publish_issue', { handle, destination: 'demo/repo' });
  expect(pending.structuredContent?.status).toBe('approval_required');

  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await page.getByRole('button', { name: /Approval Center/ }).click();
  await expect(page.getByText(pending.structuredContent!.challenge_id, { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Approve Operation', exact: true }).click();
  await expect(page.getByText('Challenge approved successfully.', { exact: false })).toBeVisible();
  const exact = { handle, destination: 'demo/repo', challenge_id: pending.structuredContent!.challenge_id };
  expect((await tool('aegis_publish_issue', exact)).structuredContent?.status).toBe('published');
  expect((await tool('aegis_publish_issue', exact)).isError).toBe(true);
  const second = await tool('aegis_publish_issue', { handle, destination: 'demo/repo' });
  expect((await request.post(`${baseURL}/api/v1/approvals/${second.structuredContent!.challenge_id}/approve`, {headers:{Authorization:'Bearer '+admin}})).status()).toBe(200);
  expect((await tool('aegis_publish_issue', {handle,destination:'demo/repo',challenge_id:second.structuredContent!.challenge_id})).structuredContent?.status).toBe('published');
  const third = await tool('aegis_publish_issue', { handle, destination: 'demo/repo' });
  expect((await request.post(`${baseURL}/api/v1/approvals/${third.structuredContent!.challenge_id}/approve`, {headers:{Authorization:'Bearer '+admin}})).status()).toBe(200);
  const observedEffects = async () => {
    const response = await request.get(baseURL + '/api/v1/events?limit=100', {headers:{Authorization:'Bearer '+admin}});
    expect(response.status()).toBe(200);
    const events = (await response.json()).events as Array<{decision_code:string}>;
    return {acquisitions:events.filter(e=>e.decision_code==='CREDENTIAL_ACQUIRED').length,dispatchMarkers:events.filter(e=>e.decision_code==='DISPATCH_STARTED').length};
  };
  const beforeExhausted=await observedEffects();
  expect(beforeExhausted.acquisitions).toBe(2);
  const exhausted=await tool('aegis_publish_issue', {handle,destination:'demo/repo',challenge_id:third.structuredContent!.challenge_id});
  expect(exhausted.isError).toBe(true);
  expect(await observedEffects()).toEqual(beforeExhausted);
  await page.screenshot({ path: resolve(screenshots, '02-approval.png'), fullPage: true });

  const confidential = await tool('aegis_read_document', { resource: 'demo/confidential-document' });
  const transformed = await tool('aegis_transform_document', { handles: [confidential.structuredContent!.handle], operation: 'redact', options: { redact: ['Synthetic'] } });
  expect(transformed.structuredContent?.classification).toBe('confidential');
  expect((await tool('aegis_publish_issue', { handle: transformed.structuredContent!.handle, destination: 'demo/repo' })).isError).toBe(true);
  await page.getByRole('button', { name: 'Network Inspector', exact: true }).click();
  await expect(page.getByRole('table', { name: 'Observed destination operations' })).toContainText('DATA_FLOW_DENIED');
  await expect(page.getByRole('table', { name: 'Observed destination operations' })).toContainText('No confirmed transmission');
  await page.screenshot({ path: resolve(screenshots, '05-network.png'), fullPage: true });
  await page.getByRole('button', { name: 'Security Coverage', exact: true }).click();
  await expect(page.getByRole('table', { name: 'Declared security coverage' })).toContainText('Unavailable');
  await expect(page.getByRole('table', { name: 'Declared security coverage' })).toContainText('Cooperative');
  await page.screenshot({ path: resolve(screenshots, '06-coverage.png'), fullPage: true });
  await page.getByRole('button', { name: 'Security Research', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('No measured research results are loaded');
  await page.getByRole('button', { name: 'Info Flow Graph', exact: true }).click();
  await expect(page.getByRole('img', { name: 'Observed causal relationships' })).toBeVisible();
  await page.getByRole('button', { name: 'Inspect DATA_FLOW_DENIED', exact: true }).first().click();
  await expect(page.getByLabel('Incident reconstruction')).toContainText('No confirmed transmission');
  await page.getByPlaceholder('Enter opaque handle', { exact: false }).fill(transformed.structuredContent!.handle);
  await page.getByRole('button', { name: 'Trace Lineage', exact: true }).click();
  await expect(page.getByText('Lineage Graph (2 nodes)')).toBeVisible();
  await page.screenshot({ path: resolve(screenshots, '03-lineage.png'), fullPage: true });

  await page.getByRole('button', { name: 'Capability Policies', exact: true }).click();
  await expect(page.getByText('mock-reader', { exact: true })).toBeVisible();
  await page.locator('textarea').fill('version: 2\ndefault: deny\ncapabilities: []\n');
  await page.getByRole('button', { name: 'Validate Syntax', exact: true }).click();
  await expect(page.getByText('Schema Valid', { exact: false })).toBeVisible();
  await page.getByRole('button', { name: 'Policy Replay', exact: true }).click();
  await page.locator('textarea').fill('version: 2\ndefault: deny\ncapabilities: []\n');
  await page.getByRole('button', { name: 'Simulate Historical Decisions', exact: true }).click();
  await expect(page.getByText('Historical Decisions Evaluated:', { exact: true })).toBeVisible();
  await page.screenshot({ path: resolve(screenshots, '04-replay.png'), fullPage: true });

  const worker = await tool('database__query', { table: 'synthetic_records' });
  expect(worker.isError).not.toBe(true);
  await tool('aegis_read_document', { resource: 'demo/confidential-document', expose_raw: true });
  expect((await tool('aegis_publish_issue', { content: 'paraphrased unmanaged output', destination: 'demo/repo', session_id: 'invented-context' })).isError).toBe(true);

  for (const label of ['Overview', 'Live Events', 'AgentVault', 'Worker Isolation', 'Diagnostics & Settings']) {
    await page.getByRole('button', { name: label, exact: true }).click();
    await expect(page.locator('main h1').first()).toBeVisible().catch(async () => { await expect(page.locator('main')).toContainText('AegisMCP'); });
    if (label === 'AgentVault') {
      await expect(page.getByText('DPAPI', {exact:true})).toBeVisible();
      const inventory = page.getByRole('table', { name: 'AgentVault credential inventory' });
      await expect(inventory).toContainText('mockapi-demo');
      await expect(inventory).toContainText('workspace-default');
      await expect(inventory).toContainText('mock://mockapi');
      await expect(page.getByText('Authority configured', { exact: true })).toBeVisible();
      await expect(page.getByRole('table',{name:'AgentVault execution authority'})).toContainText('mockapi-demo');
      await expect(page.getByRole('table',{name:'AgentVault credential grants'})).toContainText('Expired, exhausted or obsolete policy');
      await page.setViewportSize({width:1440,height:1800});
      await page.screenshot({ path: resolve(screenshots, '07-agentvault.png'), fullPage: true });
      await page.setViewportSize({width:1440,height:1000});
      await page.getByRole('button',{name:'Revoke grant',exact:true}).click();
      await expect(page.getByText('No identified credential-use grants.',{exact:false})).toBeVisible();
    }
    if (label === 'Worker Isolation') {
      await expect(page.getByLabel('Active MCP inventory')).toContainText('aegis_github');
      await expect(page.getByText('Container isolation specification (not activated)', { exact: true })).toBeVisible();
    }
  }
  await page.getByRole('button', { name: 'Live Events', exact: true }).click();
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(page.getByText('DATA_FLOW_DENIED', { exact: true }).first()).toBeVisible();
  await page.screenshot({ path: resolve(screenshots, '05-events.png'), fullPage: true });

  // Authenticated SSE is a real backend stream; no bearer token appears in URL.
  const streamController = new AbortController();
  const stream = await fetch(baseURL + '/api/v1/events/stream', { headers: { Authorization: 'Bearer ' + admin }, signal: streamController.signal });
  expect(stream.status).toBe(200);
  const reader = stream.body!.getReader();
  expect(new TextDecoder().decode((await reader.read()).value)).toContain('event: connected');
  await tool('aegis_security_status', {});
  // Generate a durable auth decision, then inspect the streamed frame.
  await tool('aegis_read_document', { resource: 'demo/public-document' });
  const frame = new TextDecoder().decode((await reader.read()).value);
  expect(frame).toContain('event: audit'); streamController.abort(); await reader.cancel().catch(() => {});

  await client.close(); await stopService(); await startService(); await connectClient();
  const afterRestart = await tool('aegis_security_status', {});
  expect(afterRestart.structuredContent?.taint).toBe('restricted');
  const grantState=await request.get(baseURL+'/api/v1/agentvault/grants',{headers:{Authorization:'Bearer '+admin}});
  expect((await grantState.json()).grants).toHaveLength(0);
  const events = await request.get(baseURL + '/api/v1/events', { headers: { Authorization: 'Bearer ' + admin } });
  expect((await events.json()).count).toBeGreaterThan(10);
  const persistedGraph = await request.get(baseURL + '/api/v1/graph', { headers: { Authorization: 'Bearer ' + admin } });
  expect((await persistedGraph.json()).nodes.length).toBeGreaterThan(10);
  const authorityResponse = await request.get(baseURL + '/api/v1/agentvault/authorities', {headers:{Authorization:'Bearer '+admin}});
  const authorityRows = (await authorityResponse.json()).authorities as Array<{execution_id:string;parent_operation_id:string;grant_id?:string;credential_alias?:string}>;
  const graphResponse = await request.get(baseURL + '/api/v1/graph', {headers:{Authorization:'Bearer '+admin}});
  const graphNodes = (await graphResponse.json()).nodes as Array<{id:string;metadata?:{broker_execution_id?:string;credential_grant_id?:string}}>;
  const credentialExecutions = authorityRows.filter(row=>row.credential_alias==='mockapi-demo');
  expect(credentialExecutions).toHaveLength(2);
  for (const row of credentialExecutions) {
    const node = graphNodes.find(node=>node.id==='op:'+row.parent_operation_id);
    expect(node?.metadata?.broker_execution_id).toBe(row.execution_id);
    expect(node?.metadata?.credential_grant_id).toBe(row.grant_id);
  }
  await page.reload();
  await expect(page.getByRole('alert')).toContainText('Authentication required');
  await authenticate(page);
  expect(await page.evaluate(() => localStorage.getItem('aegis_mgmt_token'))).toBeNull();
  await page.screenshot({ path: resolve(screenshots, '06-restart.png'), fullPage: true });
});
