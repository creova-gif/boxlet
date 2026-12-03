// Stub `boxlet serve --stdio` for SDK tests: line-delimited JSON-RPC.
import readline from 'node:readline';

const rl = readline.createInterface({ input: process.stdin });

const record = (runId, status) => ({
  run_id: runId,
  container_id: 'c_test',
  status,
  created_at: '2026-01-01T00:00:00Z',
  started_at: null,
  finished_at: null,
  result: null,
  error: null,
});

rl.on('line', (line) => {
  line = line.trim();
  if (!line) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }) + '\n',
    );
    return;
  }
  const rid = req.id;
  if (req.jsonrpc !== '2.0') {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: rid, error: { code: -32600, message: 'invalid JSON-RPC version' } }) + '\n',
    );
    return;
  }
  if (rid === undefined || rid === null) return; // notification
  let resp;
  switch (req.method) {
    case 'run.submit':
      resp = { jsonrpc: '2.0', id: rid, result: record('run_7-1', 'queued') };
      break;
    case 'run.get':
      resp = { jsonrpc: '2.0', id: rid, result: record('run_7-1', 'succeeded') };
      break;
    case 'run.cancel':
      resp = { jsonrpc: '2.0', id: rid, result: record('run_7-1', 'cancelled') };
      break;
    default:
      resp = { jsonrpc: '2.0', id: rid, error: { code: -32601, message: `method not found: ${req.method}` } };
  }
  process.stdout.write(JSON.stringify(resp) + '\n');
});
