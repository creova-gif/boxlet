# boxlet-client

Python SDK for the [`boxlet serve`](../../docs/adr/015-serve-transport-run-registry-and-control-api.md)
API — HTTP/1.1 over a Unix domain socket, zero third-party dependencies
(Python 3.9+).

## Usage

```python
from boxlet_client import BoxletClient, BoxletError

client = BoxletClient()  # $XDG_RUNTIME_DIR/boxlet/serve.sock or /tmp/boxlet-$UID/serve.sock

health = client.healthz()          # {"status": "ok", "backend": ..., "workers": N}
run = client.submit_run(
    "/path/to/bundle",
    policy={"memory_bytes": 268435456, "timeout_secs": 60},
)
record = client.wait(run.run_id, timeout=120)
print(record.status, client.output(run.run_id))
```

## Transports

- **`BoxletClient`** — HTTP/1.1 over the serve Unix socket (canonical).
- **`StdioClient`** — line-delimited JSON-RPC 2.0 over a spawned
  `boxlet serve --stdio` subprocess (`run.submit`/`run.get`/`run.cancel`),
  for agent harnesses that embed boxlet as a child process:

```python
from boxlet_client import StdioClient

with StdioClient() as client:  # spawns `boxlet serve --stdio`
    run = client.submit_run("/path/to/bundle")
```

## Verify helpers

`verify_template` / `verify_receipt` wrap `boxlet template-verify --json`
and `boxlet verify --json`, returning the parsed reports. They shell out
to the boxlet binary (`BOXLET_BIN` env or PATH) so signature verification
always uses the canonical implementation:

```python
from boxlet_client import verify_template, verify_receipt

tpl = verify_template("tpl.json", bundle="bundle")   # {valid, template, checks}
rcpt = verify_receipt("receipt.json", ledger="audit.jsonl")
```

## API surface

| Method | Endpoint | Returns |
|---|---|---|
| `healthz()` | `GET /healthz` | `{status, backend, workers}` |
| `submit_run(bundle, ...)` | `POST /runs` | `RunRecord` (202, queued) |
| `get_run(run_id)` | `GET /runs/{id}` | `RunRecord` |
| `cancel_run(run_id)` | `DELETE /runs/{id}` | `RunRecord` |
| `output(run_id, stream)` | `GET /runs/{id}/output?stream=` | `bytes` |
| `artifacts(run_id)` | `GET /runs/{id}/artifacts` | receipt/diff refs |
| `wait(run_id, ...)` | polls `get_run` | terminal `RunRecord` |

`RunRecord.status` is a `RunStatus` enum (`queued|running|succeeded|failed|cancelled`);
`record.error` is an `ApiError` with the stable snake_case `code` from the
ADR-015 error table. Server error envelopes raise `BoxletError` with `.code`,
`.message`, `.retryable`.

## Tests

```bash
cd sdks/python && python3 -m unittest discover -s tests -v
```

The tests run a stub HTTP-over-UDS server in-process — no boxlet binary needed.
