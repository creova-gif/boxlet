#!/usr/bin/env python3
"""Stub `boxlet` binary for verify-helper tests: echoes canned JSON."""

import json
import sys

argv = sys.argv[1:]
# Record invocation for assertions via a side file when BOXLET_STUB_LOG set.
import os
log = os.environ.get("BOXLET_STUB_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(argv) + "\n")

if argv[:2] == ["template-verify", "x"] or (len(argv) >= 2 and argv[0] == "template-verify"):
    print(json.dumps({
        "valid": True,
        "template": "stub",
        "checks": [{"name": "schema", "ok": True, "detail": "boxlet-template/v1"}],
    }))
elif argv and argv[0] == "verify":
    print(json.dumps({
        "receipt_id": "rcpt_test",
        "valid": False,
        "checks": [{"name": "signature", "ok": False, "detail": "bad sig"}],
    }))
elif argv and argv[0] == "template-compose":
    print("composed template 'delta' -> composed.json")
elif argv and argv[0] == "snapshot-gc":
    print(json.dumps({
        "scanned": 3,
        "removed": ["old-snap"],
        "freed_bytes": 4096,
        "errors": [],
        "dry_run": "--dry-run" in argv,
    }))
elif argv and argv[0] == "template-index":
    print(json.dumps({
        "schema": "boxlet-template-index/v1",
        "generated_at_unix_ms": 0,
        "dir": argv[1] if len(argv) > 1 else "registry",
        "templates": [{
            "name": "stub", "file": "a.json", "sha256": "00",
            "parsed": True, "valid": True, "key_id": None,
            "failed_checks": [],
        }],
    }))
else:
    sys.stderr.write("stub: unexpected argv " + repr(argv) + "\n")
    sys.exit(2)
