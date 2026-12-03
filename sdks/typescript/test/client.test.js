// Tests for @boxlet/client against a stub HTTP-over-UDS server.
// Run: node --test test/

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  BoxletClient,
  BoxletError,
  StdioClient,
  buildTemplateIndex,
  composeTemplates,
  defaultSocketPath,
  gcSnapshots,
  verifyReceipt,
  verifyTemplate,
} from '../index.js';

function makeRecord(runId = 'run_1-1', status = 'succeeded') {
  return {
    run_id: runId,
    container_id: 'c_test',
    status,
    created_at: '2026-01-01T00:00:00Z',
    started_at: '2026-01-01T00:00:01Z',
    finished_at: '2026-01-01T00:00:02Z',
    result: status === 'succeeded' ? { stdout_b64: 'aGk=', exit_code: 0 } : null,
    error: null,
  };
}

/**
 * @param {(req: http.IncomingMessage, res: http.ServerResponse, body: Buffer) => void} handler
 */
async function withServer(handler, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), 'boxlet-sdk-test-'));
  const sockPath = path.join(dir, 'serve.sock');
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => handler(req, res, Buffer.concat(chunks)));
  });
  await new Promise((resolve) => server.listen(sockPath, resolve));
  try {
    await fn(sockPath);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
}

const json = (res, status, obj) => {
  const payload = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(payload);
};

test('healthz', async () => {
  await withServer((req, res) => {
    assert.equal(req.url, '/healthz');
    json(res, 200, { status: 'ok', backend: 'unavailable', workers: 4 });
  }, async (sock) => {
    const client = new BoxletClient(sock);
    const result = await client.healthz();
    assert.equal(result.status, 'ok');
    assert.equal(result.workers, 4);
  });
});

test('submit and wait', async () => {
  /** @type {any} */
  let submitted = null;
  await withServer((req, res, body) => {
    if (req.method === 'POST' && req.url === '/runs') {
      submitted = JSON.parse(body.toString());
      return json(res, 202, makeRecord('run_9-1', 'queued'));
    }
    if (req.method === 'GET' && req.url === '/runs/run_9-1') {
      return json(res, 200, makeRecord('run_9-1'));
    }
    if (req.method === 'GET' && req.url === '/runs/run_9-1/output?stream=stdout') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      return res.end('hi\n');
    }
    json(res, 404, { error: { code: 'invalid_request', message: 'no route', retryable: false } });
  }, async (sock) => {
    const client = new BoxletClient(sock);
    const record = await client.submitRun('/b', {
      id: 'run_9-1',
      policy: { memory_bytes: 1024 },
      timeout_secs: 30,
    });
    assert.equal(record.run_id, 'run_9-1');
    assert.equal(record.status, 'queued');
    assert.equal(submitted.id, 'run_9-1');
    assert.equal(submitted.timeout_secs, 30);

    const done = await client.wait('run_9-1', { timeoutMs: 5000 });
    assert.equal(done.status, 'succeeded');
    assert.equal((await client.output('run_9-1')).toString(), 'hi\n');
  });
});

test('error envelope raises BoxletError', async () => {
  await withServer((req, res) => {
    json(res, 404, {
      error: { code: 'run_not_found', message: 'unknown', retryable: false },
    });
  }, async (sock) => {
    const client = new BoxletClient(sock);
    await assert.rejects(
      () => client.getRun('run_nope'),
      (e) => e instanceof BoxletError && e.code === 'run_not_found',
    );
  });
});

test('transport error', async () => {
  const client = new BoxletClient('/nonexistent/serve.sock', { timeoutMs: 1000 });
  await assert.rejects(
    () => client.healthz(),
    (e) => e instanceof BoxletError && e.code === 'transport_error' && e.retryable,
  );
});

test('default socket path', () => {
  const expected = process.env.XDG_RUNTIME_DIR
    ? path.join(process.env.XDG_RUNTIME_DIR, 'boxlet', 'serve.sock')
    : `/tmp/boxlet-${process.getuid()}/serve.sock`;
  assert.equal(defaultSocketPath(), expected);
});

const STUB_SERVER = path.join(
  path.dirname(new URL(import.meta.url).pathname),
  '..',
  'stub_stdio_server.js',
);

test('stdio client submit/get/cancel roundtrip', async () => {
  const client = new StdioClient([process.execPath, STUB_SERVER]);
  try {
    const run = await client.submitRun('/b', { id: 'run_7-1', timeout_secs: 5 });
    assert.equal(run.run_id, 'run_7-1');
    assert.equal(run.status, 'queued');

    const got = await client.getRun('run_7-1');
    assert.equal(got.status, 'succeeded');

    const cancelled = await client.cancelRun('run_7-1');
    assert.equal(cancelled.status, 'cancelled');
  } finally {
    client.close();
  }
});

test('stdio client method not found maps to BoxletError', async () => {
  const client = new StdioClient([process.execPath, STUB_SERVER]);
  try {
    await assert.rejects(
      () => client._rpc('run.bogus'),
      (e) => e instanceof BoxletError && e.code === 'method_not_found',
    );
  } finally {
    client.close();
  }
});

test('stdio client missing executable rejects', async () => {
  const client = new StdioClient(['definitely-not-a-real-binary-xyz']);
  try {
    await assert.rejects(
      () => client.getRun('run_x'),
      (e) => e instanceof BoxletError && e.code === 'transport_error',
    );
  } finally {
    client.close();
  }
});

// -- verify helpers ---------------------------------------------------------

const STUB_BOXLET = path.join(
  path.dirname(new URL(import.meta.url).pathname),
  '..',
  'stub_boxlet.mjs',
);

test('verifyTemplate args and report', async () => {
  const logFile = path.join(
    path.dirname(new URL(import.meta.url).pathname),
    '.stub_argv.jsonl',
  );
  const { writeFileSync, readFileSync, rmSync, chmodSync } = await import('node:fs');
  chmodSync(STUB_BOXLET, 0o755);
  writeFileSync(logFile, '');
  process.env.BOXLET_BIN = STUB_BOXLET;
  process.env.BOXLET_STUB_LOG = logFile;
  try {
    const report = await verifyTemplate('tpl.json', {
      bundle: 'bundle',
      keyFingerprint: 'ed25519:abc',
    });
    assert.equal(report.valid, true);
    assert.equal(report.template, 'stub');
    const inv = JSON.parse(readFileSync(logFile, 'utf8').trim().split('\n')[0]);
    assert.deepEqual(inv, [
      'template-verify', 'tpl.json', '--json',
      '--bundle', 'bundle',
      '--key-fingerprint', 'ed25519:abc',
    ]);
  } finally {
    delete process.env.BOXLET_BIN;
    delete process.env.BOXLET_STUB_LOG;
    rmSync(logFile, { force: true });
  }
});

test('verifyReceipt returns report even when invalid (exit 1)', async () => {
  const { chmodSync } = await import('node:fs');
  chmodSync(STUB_BOXLET, 0o755);
  process.env.BOXLET_BIN = STUB_BOXLET;
  try {
    const report = await verifyReceipt('rcpt.json', {
      ledger: 'audit.jsonl',
      checkpoint: 'cp.json',
      keyFingerprint: 'ed25519:abc',
    });
    assert.equal(report.valid, false);
    assert.equal(report.receipt_id, 'rcpt_test');
  } finally {
    delete process.env.BOXLET_BIN;
  }
});

test('verify helpers missing binary raises BoxletError', async () => {
  process.env.BOXLET_BIN = '/nonexistent/boxlet';
  try {
    await assert.rejects(
      () => verifyTemplate('tpl.json'),
      (e) => e instanceof BoxletError && e.code === 'transport_error',
    );
  } finally {
    delete process.env.BOXLET_BIN;
  }
});

test('composeTemplates runs template-compose and returns out path', async () => {
  const { chmodSync, writeFileSync, readFileSync, rmSync } = await import('node:fs');
  const logFile = path.join(
    path.dirname(new URL(import.meta.url).pathname),
    '.stub_argv.jsonl',
  );
  chmodSync(STUB_BOXLET, 0o755);
  writeFileSync(logFile, '');
  process.env.BOXLET_BIN = STUB_BOXLET;
  process.env.BOXLET_STUB_LOG = logFile;
  try {
    const out = await composeTemplates('base.json', 'delta.json', 'composed.json');
    assert.equal(out, 'composed.json');
    const inv = JSON.parse(readFileSync(logFile, 'utf8').trim().split('\n')[0]);
    assert.deepEqual(inv, [
      'template-compose',
      '--base', 'base.json',
      '--delta', 'delta.json',
      '-o', 'composed.json',
    ]);
  } finally {
    delete process.env.BOXLET_BIN;
    delete process.env.BOXLET_STUB_LOG;
    rmSync(logFile, { force: true });
  }
});

test('buildTemplateIndex returns index manifest', async () => {
  const { chmodSync } = await import('node:fs');
  chmodSync(STUB_BOXLET, 0o755);
  process.env.BOXLET_BIN = STUB_BOXLET;
  try {
    const index = await buildTemplateIndex('registry');
    assert.equal(index.schema, 'boxlet-template-index/v1');
    assert.equal(index.templates[0].file, 'a.json');
    assert.equal(index.templates[0].valid, true);
  } finally {
    delete process.env.BOXLET_BIN;
  }
});

test('gcSnapshots returns GcReport', async () => {
  const { chmodSync, writeFileSync, readFileSync, rmSync } = await import('node:fs');
  const logFile = path.join(
    path.dirname(new URL(import.meta.url).pathname),
    '.stub_argv.jsonl',
  );
  chmodSync(STUB_BOXLET, 0o755);
  writeFileSync(logFile, '');
  process.env.BOXLET_BIN = STUB_BOXLET;
  process.env.BOXLET_STUB_LOG = logFile;
  try {
    const report = await gcSnapshots('snaps', {
      olderThan: 3600,
      maxCount: 10,
      keep: ['base'],
      dryRun: true,
    });
    assert.equal(report.dry_run, true);
    assert.deepEqual(report.removed, ['old-snap']);
    const inv = JSON.parse(readFileSync(logFile, 'utf8').trim().split('\n')[0]);
    assert.deepEqual(inv, [
      'snapshot-gc', '--dir', 'snaps', '--json',
      '--older-than', '3600',
      '--max-count', '10',
      '--keep', 'base',
      '--dry-run',
    ]);
  } finally {
    delete process.env.BOXLET_BIN;
    delete process.env.BOXLET_STUB_LOG;
    rmSync(logFile, { force: true });
  }
});

test('composeTemplates nonzero exit raises BoxletError', async () => {
  const { writeFileSync, chmodSync, rmSync } = await import('node:fs');
  const failStub = path.join(
    path.dirname(new URL(import.meta.url).pathname),
    '..',
    '.stub_fail.sh',
  );
  writeFileSync(failStub, '#!/bin/sh\necho "compose boom" >&2\nexit 3\n');
  chmodSync(failStub, 0o755);
  process.env.BOXLET_BIN = failStub;
  try {
    await assert.rejects(
      () => composeTemplates('b.json', 'd.json', 'o.json'),
      (e) => e instanceof BoxletError && e.code === 'execution_failed',
    );
  } finally {
    delete process.env.BOXLET_BIN;
    rmSync(failStub, { force: true });
  }
});
