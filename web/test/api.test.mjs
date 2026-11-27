import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

async function loadAPI() {
  const source = await readFile(new URL('../src/services/api.ts', import.meta.url), 'utf8');
  const compiled = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
  globalThis.localStorage = { removeItem() {}, setItem() { throw new Error('administrative token persisted'); } };
  return import(`data:text/javascript;base64,${Buffer.from(compiled + '\n// ' + Math.random()).toString('base64')}`);
}

test('management token stays in memory and travels only in Authorization', async () => {
  const { api, setManagementToken, getManagementToken } = await loadAPI();
  setManagementToken('synthetic-unit-admin');
  assert.equal(getManagementToken(), 'synthetic-unit-admin');
  globalThis.fetch = async (url, opts) => {
    assert.equal(url, '/api/v1/status');
    assert.equal(opts.headers.get('Authorization'), 'Bearer synthetic-unit-admin');
    assert.ok(!url.includes('synthetic'));
    return new Response(JSON.stringify({ mode: 'broker' }), { status: 200 });
  };
  assert.deepEqual(await api.getStatus(), { mode: 'broker' });
  const reloaded = await loadAPI();
  assert.equal(reloaded.getManagementToken(), '');
});

test('replay submits candidate to backend and returns observed differences', async () => {
  const { api } = await loadAPI();
  globalThis.fetch = async (url, opts) => {
    assert.equal(url, '/api/v1/replay');
    assert.equal(opts.method, 'POST');
    assert.deepEqual(JSON.parse(opts.body), { yaml: 'version: 2\ndefault: deny' });
    return new Response(JSON.stringify({ denied_to_allowed: 3, indeterminate: 2 }), { status: 200 });
  };
  assert.deepEqual(await api.replayPolicy('version: 2\ndefault: deny'), { denied_to_allowed: 3, indeterminate: 2 });
});

test('authentication failures and backend failures remain visible', async () => {
  const { api } = await loadAPI();
  globalThis.fetch = async () => new Response('Unauthorized', { status: 401 });
  await assert.rejects(api.getStatus(), /Authentication required/);
  globalThis.fetch = async () => new Response('audit unavailable', { status: 503 });
  await assert.rejects(api.getEvents(), /503/);
});
