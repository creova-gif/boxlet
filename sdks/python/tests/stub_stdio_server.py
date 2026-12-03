"""Stub `boxlet serve --stdio` for SDK tests: line-delimited JSON-RPC."""

import json
import sys


def record(run_id, status):
    return {
        "run_id": run_id,
        "container_id": "c_test",
        "status": status,
        "created_at": "2026-01-01T00:00:00Z",
        "started_at": None,
        "finished_at": None,
        "result": None,
        "error": None,
    }


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            rid = req.get("id")
            method = req.get("method")
            if req.get("jsonrpc") != "2.0":
                resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32600, "message": "invalid JSON-RPC version"}}
            elif rid is None:
                continue  # notification: no response
            elif method == "run.submit":
                resp = {"jsonrpc": "2.0", "id": rid, "result": record("run_7-1", "queued")}
            elif method == "run.get":
                resp = {"jsonrpc": "2.0", "id": rid, "result": record("run_7-1", "succeeded")}
            elif method == "run.cancel":
                resp = {"jsonrpc": "2.0", "id": rid, "result": record("run_7-1", "cancelled")}
            elif method == "run.bogus":
                resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found: run.bogus"}}
            else:
                resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"method not found: {method}"}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
