"""Verify helpers wrapping `boxlet template verify` / `boxlet verify` (ADR-020/021).

These shell out to the boxlet binary so signature verification always uses
the canonical implementation — no ported crypto in the SDK. The binary is
resolved from `BOXLET_BIN` or PATH.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any, Optional

from .client import BoxletError


def _boxlet_bin() -> str:
    env = os.environ.get("BOXLET_BIN")
    if env:
        return env
    found = shutil.which("boxlet")
    if found is None:
        raise BoxletError(
            "transport_error",
            "boxlet binary not found on PATH (set BOXLET_BIN)",
            retryable=False,
        )
    return found


def _run_json(argv: list[str]) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise BoxletError("transport_error", f"boxlet verify failed: {e}") from e
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        raise BoxletError(
            "protocol_error",
            f"boxlet verify produced non-JSON output: {proc.stdout[:200]!r} stderr={proc.stderr[:200]!r}",
        ) from e


def verify_template(
    template: str,
    *,
    bundle: Optional[str] = None,
    key_fingerprint: Optional[str] = None,
) -> dict[str, Any]:
    """Run `boxlet template-verify --json`; returns the parsed report
    `{valid, template, checks: [{name, ok, detail}]}`."""
    argv = [_boxlet_bin(), "template-verify", template, "--json"]
    if bundle is not None:
        argv += ["--bundle", bundle]
    if key_fingerprint is not None:
        argv += ["--key-fingerprint", key_fingerprint]
    return _run_json(argv)


def verify_receipt(
    receipt: str,
    *,
    ledger: Optional[str] = None,
    checkpoint: Optional[str] = None,
    key_fingerprint: Optional[str] = None,
) -> dict[str, Any]:
    """Run `boxlet verify --json`; returns `{receipt_id, valid, checks}`.

    `ledger`/`checkpoint` enable the audit-chain and anti-rollback checks
    (same semantics as the CLI flags).
    """
    argv = [_boxlet_bin(), "verify", receipt, "--json"]
    if ledger is not None:
        argv += ["--ledger", ledger]
    if checkpoint is not None:
        argv += ["--checkpoint", checkpoint]
    if key_fingerprint is not None:
        argv += ["--key-fingerprint", key_fingerprint]
    return _run_json(argv)
