"""Template/receipt helpers wrapping boxlet CLI subcommands (ADR-020/021).

These shell out to the boxlet binary so signature verification, template
composition, and indexing always use the canonical implementation — no
ported crypto or manifest logic in the SDK. The binary is resolved from
`BOXLET_BIN` or PATH.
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


def compose_templates(base: str, delta: str, out: str) -> str:
    """Run `boxlet template-compose --base <base> --delta <delta> -o <out>`.

    Layers the delta template over the base (ADR-020 base+delta) and returns
    the output path. Both inputs are signature-verified by the CLI before
    composing; the output is unsigned pending `template-sign`.
    """
    argv = [
        _boxlet_bin(),
        "template-compose",
        "--base",
        base,
        "--delta",
        delta,
        "-o",
        out,
    ]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise BoxletError("transport_error", f"boxlet template-compose failed: {e}") from e
    if proc.returncode != 0:
        raise BoxletError(
            "execution_failed",
            f"boxlet template-compose exited {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}",
        )
    return out


def build_template_index(directory: str) -> dict[str, Any]:
    """Run `boxlet template-index <dir> --json`.

    Returns the `boxlet-template-index/v1` manifest: per-file sha256,
    parse/verify status, `key_id`, and failed check names.
    """
    return _run_json([_boxlet_bin(), "template-index", directory, "--json"])


def gc_snapshots(
    directory: str,
    *,
    older_than: Optional[int] = None,
    max_count: Optional[int] = None,
    max_bytes: Optional[int] = None,
    keep: Optional[list[str]] = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run `boxlet snapshot-gc --dir <dir> --json`.

    Returns the `GcReport` `{scanned, removed, freed_bytes, errors,
    dry_run}`. Retention semantics match the CLI: TTL by directory mtime,
    oldest-first `max_count`/`max_bytes` eviction, `keep` pins.
    """
    argv = [_boxlet_bin(), "snapshot-gc", "--dir", directory, "--json"]
    if older_than is not None:
        argv += ["--older-than", str(older_than)]
    if max_count is not None:
        argv += ["--max-count", str(max_count)]
    if max_bytes is not None:
        argv += ["--max-bytes", str(max_bytes)]
    for k in keep or []:
        argv += ["--keep", k]
    if dry_run:
        argv += ["--dry-run"]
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
