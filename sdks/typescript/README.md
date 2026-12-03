# @boxlet/client

TypeScript/JavaScript SDK for the [`boxlet serve`](../../docs/adr/015-serve-transport-run-registry-and-control-api.md)
API — HTTP/1.1 over a Unix domain socket, zero dependencies, Node >= 18.

## Usage

```js
import { BoxletClient } from '@boxlet/client';

const client = new BoxletClient(); // $XDG_RUNTIME_DIR/boxlet/serve.sock or /tmp/boxlet-$UID/serve.sock

const health = await client.healthz(); // { status, backend, workers }
const run = await client.submitRun('/path/to/bundle', {
  policy: { memory_bytes: 268435456, timeout_secs: 60 },
});
const record = await client.wait(run.run_id, { timeoutMs: 120_000 });
console.log(record.status, (await client.output(run.run_id)).toString());
```

## Transports

- **`BoxletClient`** — HTTP/1.1 over the serve Unix socket (canonical).
- **`StdioClient`** — line-delimited JSON-RPC 2.0 over a spawned
  `boxlet serve --stdio` subprocess (`run.submit`/`run.get`/`run.cancel`):

```js
import { StdioClient } from '@boxlet/client';

const client = new StdioClient(); // spawns `boxlet serve --stdio`
const run = await client.submitRun('/path/to/bundle');
client.close();
```

## Verify helpers

`verifyTemplate` / `verifyReceipt` wrap `boxlet template-verify --json`
and `boxlet verify --json` (binary via `BOXLET_BIN` or PATH), returning
the parsed reports — including `valid: false` reports, since verify
commands exit non-zero on invalid artifacts:

```js
import { verifyTemplate, verifyReceipt } from '@boxlet/client';

const tpl = await verifyTemplate('tpl.json', { bundle: 'bundle' });
const rcpt = await verifyReceipt('receipt.json', { ledger: 'audit.jsonl' });
```

## API surface

| Method | Endpoint | Returns |
|---|---|---|
| `healthz()` | `GET /healthz` | `{status, backend, workers}` |
| `submitRun(bundle, opts)` | `POST /runs` | `RunRecord` (202, queued) |
| `getRun(runId)` | `GET /runs/{id}` | `RunRecord` |
| `cancelRun(runId)` | `DELETE /runs/{id}` | `RunRecord` |
| `output(runId, stream?)` | `GET /runs/{id}/output?stream=` | `Buffer` |
| `artifacts(runId)` | `GET /runs/{id}/artifacts` | receipt/diff refs |
| `wait(runId, opts?)` | polls `getRun` | terminal `RunRecord` |

`RunRecord.status` is `'queued'|'running'|'succeeded'|'failed'|'cancelled'`;
`record.error` carries the stable snake_case `code` from the ADR-015 error
table. Server error envelopes reject with `BoxletError` (`.code`,
`.message`, `.retryable`).

## Tests

```bash
cd sdks/typescript && node --test
```

Tests run against an in-process stub HTTP-over-UDS server — no boxlet
binary needed.
