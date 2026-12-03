// Measures the actual executable/daemon/stdio bridge with the official MCP SDK.
// All data, credentials and provider executions are synthetic and local.
import { spawn, spawnSync } from 'node:child_process';
import { readFile, writeFile, mkdtemp, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createServer } from 'node:net';
import { cpus, totalmem, platform, arch } from 'node:os';
import { performance } from 'node:perf_hooks';
import { createHash } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const root = resolve('..');
const binary = process.env.AEGIS_PERF_BINARY || resolve(root, 'bin/aegis.exe');
const manifest = JSON.parse((await readFile(resolve(root, 'bin/release-manifest.json'), 'utf8')).replace(/^\uFEFF/, ''));
const binarySha256 = createHash('sha256').update(await readFile(binary)).digest('hex');
if (binarySha256 !== manifest.binary_sha256) throw new Error('benchmark binary does not match the source/build manifest');
const output = resolve(process.env.AEGIS_PERF_OUTPUT || resolve(root, 'artifacts/verification/performance'));
const fullMatrix = process.env.AEGIS_PERF_MATRIX === '1';
await mkdir(output, { recursive: true });
const state = await mkdtemp(resolve(output, 'performance-runtime-'));
const port = await new Promise(resolvePort => { const server = createServer(); server.listen(0, '127.0.0.1', () => { const port = server.address().port; server.close(() => resolvePort(port)); }); });
const base = `http://127.0.0.1:${port}`;
const config = resolve(state, 'aegis.yaml');
const policy = resolve(state, 'policy.yaml');
await writeFile(policy, `version: 1\ndefault: deny\ncapabilities:\n  - id: performance-reader\n    principal: developer\n    provider: mockapi\n    actions: [document.read]\n    resources: ['demo/*']\n  - id: performance-writer\n    principal: developer\n    provider: mockapi\n    actions: [issue.create]\n    resources: ['demo/repo']\n    requires_approval: true\nflow_rules:\n  - source_classification: public\n    destination_classification: public\n    allowed: true\n`);
await writeFile(config, `version: 1\nmode: broker\nmanagement_addr: 127.0.0.1\nmanagement_port: ${port}\ndata_dir: ${JSON.stringify(state)}\ndatabase_path: ${JSON.stringify(resolve(state, 'audit.db'))}\npolicy_file: ${JSON.stringify(policy)}\nmax_payload_bytes: 1048576\ndemo:\n  enabled: true\n  label: SYNTHETIC\n`);
if (fullMatrix) {
  const workspace = resolve(state, 'fixture-workspace');
  await mkdir(workspace);
  for (const size of [1024, 16384, 65536, 262144, 1048576]) {
    const bytes = Math.min(size, (1 << 20) - 2048);
    const unit = 'synthetic safe business data ';
    await writeFile(resolve(workspace, `${size}.txt`), unit.repeat(Math.ceil(bytes / unit.length)).slice(0, bytes));
  }
  const source = await readFile(policy, 'utf8');
  await writeFile(policy, source.replace('flow_rules:', `  - id: performance-filesystem\n    principal: developer\n    provider: performancefs\n    actions: [read_file, list_directory]\n    resources: ['performancefs/*']\nflow_rules:`));
  const registered = spawnSync(binary, ['mcp', 'register', '--config', config, 'performancefs', 'filesystem', workspace, 'performance-filesystem'], { encoding: 'utf8', windowsHide: true });
  if (registered.status !== 0) throw new Error('reviewed filesystem benchmark fixture registration failed');
}
const startupStart = performance.now();
const daemon = spawn(binary, ['daemon', '--config', config], { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
let diagnostics = '';
daemon.stderr.on('data', data => { if (diagnostics.length < 16384) diagnostics += data.toString(); });
let token;
let client;
const measurements = [];
function processMetrics() {
  if (platform() !== 'win32') return null;
  if (!Number.isSafeInteger(daemon.pid)) throw new Error('invalid owned daemon PID');
  const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `Get-Process -Id ${daemon.pid} | Select-Object CPU,WorkingSet64,PeakWorkingSet64 | ConvertTo-Json -Compress`], { encoding: 'utf8', windowsHide: true });
  if (result.status !== 0) return null;
  return JSON.parse(result.stdout);
}
function summarize(name, latencies, elapsed, errors) {
  const sorted = [...latencies].sort((a, b) => a - b);
  const percentile = p => sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * p) - 1)];
  return { name, samples: sorted.length, completed: sorted.length - errors, errors, elapsed_ms: elapsed, median_ms: percentile(.5), p95_ms: percentile(.95), p99_ms: percentile(.99), throughput_per_second: sorted.length * 1000 / elapsed, completed_per_second: (sorted.length - errors) * 1000 / elapsed };
}
async function call(name, args) {
  const result = await client.callTool({ name, arguments: args });
  if (result.isError) throw new Error('protected benchmark operation rejected; inspect local audit evidence');
  return result.structuredContent;
}
try {
  let healthy = false;
  for (let n = 0; n < 150; n++) {
    if (daemon.exitCode !== null) throw new Error('benchmark daemon terminated during startup');
    try { if ((await fetch(base + '/api/v1/health')).ok) { healthy = true; break; } } catch { /* bounded readiness polling */ }
    await new Promise(resolveDelay => setTimeout(resolveDelay, 25));
  }
  if (!healthy) throw new Error('benchmark daemon readiness timeout');
  const startupMs = performance.now() - startupStart;
  token = (await readFile(resolve(state, 'mgmt.token'), 'utf8')).trim();
  client = new Client({ name: 'aegis-full-application-performance', version: '1' });
  const connectionStart = performance.now();
  await client.connect(new StdioClientTransport({ command: binary, args: ['serve', '--config', config], stderr: 'pipe' }));
  const connectMs = performance.now() - connectionStart;
  const before = processMetrics();
  const firstStart = performance.now();
  const publicRead = await call('aegis_read_document', { resource: 'demo/public-document' });
  const firstReadMs = performance.now() - firstStart;
  for (const concurrency of (fullMatrix ? [1, 10, 25, 50, 100] : [1, 4])) {
    const samples = fullMatrix ? 100 : 80;
    const latencies = [];
    let errors = 0;
    const begin = performance.now();
    for (let offset = 0; offset < samples; offset += concurrency) {
      await Promise.all(Array.from({ length: Math.min(concurrency, samples - offset) }, async () => {
        const start = performance.now();
        try { await call('aegis_read_document', { resource: 'demo/public-document' }); }
        catch { errors++; }
        latencies.push(performance.now() - start);
      }));
    }
    measurements.push(summarize(`MCP managed read, concurrency ${concurrency}`, latencies, performance.now() - begin, errors));
  }
  // Challenge preparation and authenticated human grant are outside the timed
  // dispatch window. They remain actual requests, never simulated approvals.
  const publicationLatencies = [];
  let publicationErrors = 0;
  for (let sample = 0; sample < 30; sample++) {
    const args = { handle: publicRead.handle, destination: 'demo/repo' };
    const pending = await call('aegis_publish_issue', args);
    const approved = await fetch(`${base}/api/v1/approvals/${pending.challenge_id}/approve`, { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
    if (!approved.ok) throw new Error('human fixture approval failed');
    const start = performance.now();
    try { await call('aegis_publish_issue', { ...args, challenge_id: pending.challenge_id }); }
    catch { publicationErrors++; }
    publicationLatencies.push(performance.now() - start);
  }
  measurements.push(summarize('MCP approved broker publication, concurrency 1', publicationLatencies, publicationLatencies.reduce((sum, latency) => sum + latency, 0), publicationErrors));
  if (fullMatrix) {
    for (const requestedBytes of [1024, 16384, 65536, 262144, 1048576]) {
      const contentBytes = Math.min(requestedBytes, (1 << 20) - 2048);
      for (const concurrency of [1, 10, 25, 50, 100]) {
        const latencies = [];
        let errors = 0;
        let returnedBytes = 0;
        const begin = performance.now();
        const args = { path: `${requestedBytes}.txt` };
        for (let offset = 0; offset < 100; offset += concurrency) {
          await Promise.all(Array.from({ length: Math.min(concurrency, 100 - offset) }, async () => {
            const started = performance.now();
            try { const result = await call('performancefs__read_file', args); returnedBytes += Buffer.byteLength(JSON.stringify(result)); } catch { errors++; }
            latencies.push(performance.now() - started);
          }));
        }
        measurements.push({
          ...summarize(`MCP reviewed filesystem read, requested content ${requestedBytes}, concurrency ${concurrency}`, latencies, performance.now() - begin, errors),
          requested_content_bytes: requestedBytes, actual_content_bytes: contentBytes,
          returned_structured_bytes: returnedBytes, mcp_argument_bytes: Buffer.byteLength(JSON.stringify(args)), concurrency,
        });
        console.log(JSON.stringify(measurements.at(-1)));
      }
    }
  }
  const after = processMetrics();
  const report = {
    scope: 'Actual executable, official SDK, stdio bridge, authenticated daemon, monitor, broker, response processing, provenance and synchronous SQLite audit/graph. Synthetic provider: no upstream network latency.',
    measured_at_utc: new Date().toISOString(), source: manifest.embedded_source, binary_sha256: binarySha256,
    environment: { os: platform(), architecture: arch(), cpu: cpus()[0]?.model, logical_cpus: cpus().length, host_memory_bytes: totalmem(), node: process.version, go_toolchain: manifest.go_toolchain },
    cold_startup_ms: startupMs, cold_mcp_connection_ms: connectMs, first_managed_read_ms: firstReadMs,
    daemon_metrics_before: before, daemon_metrics_after: after,
    daemon_cpu_seconds_delta: before && after ? after.CPU - before.CPU : null,
    measurements,
    limitations: ['Single local synthetic run; no production latency claim or external network baseline.', 'PeakWorkingSet64 covers the daemon process, not all bridge/worker/client processes.', 'No stage-level DB/policy/broker timing or overhead attribution is inferred.', 'Publication throughput excludes human/preparation waiting time.', 'Large-payload daemon measurements use reviewed filesystem responses, not credential-brokered writes.', 'The largest content fixture reserves 2048 bytes below the 1 MiB response limit.', 'Concurrency above 16 admitted requests and the 32 MiB managed-content capacity can reject work; errors remain in the measurements.', 'Latency percentiles and offered throughput include failed requests; completed throughput is reported separately.']
  };
  await writeFile(resolve(output, 'full-app-performance.json'), JSON.stringify(report, null, 2));
  console.log(JSON.stringify({ cold_startup_ms: startupMs, measurements }, null, 2));
  if (measurements.some(item => item.errors)) process.exitCode = 1;
} finally {
  if (client) await client.close();
  if (daemon.exitCode === null && token) {
    const stopped = new Promise(resolveExit => daemon.once('exit', resolveExit));
    const response = await fetch(base + '/api/v1/shutdown', { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
    if (!response.ok) throw new Error('benchmark daemon graceful shutdown rejected');
    await Promise.race([stopped, new Promise((_, reject) => setTimeout(() => reject(new Error('benchmark shutdown timeout')), 5000))]);
  } else if (daemon.exitCode === null) daemon.kill();
  if (token && diagnostics.includes(token)) throw new Error('administrative material leaked to diagnostics');
}
