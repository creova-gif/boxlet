// boxlet-client: Node SDK for the boxlet serve API (ADR-015/ADR-021).
// HTTP/1.1 over a Unix domain socket — zero dependencies, Node >= 18.

import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import readline from 'node:readline';

const execFileAsync = promisify(execFile);

const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

export class BoxletError extends Error {
  /**
   * @param {string} code stable snake_case code (ADR-015 error table)
   * @param {string} message
   * @param {boolean} [retryable]
   */
  constructor(code, message, retryable = false) {
    super(`${code}: ${message}`);
    this.name = 'BoxletError';
    this.code = code;
    this.message = message;
    this.retryable = retryable;
  }
}

/**
 * @typedef {'queued'|'running'|'succeeded'|'failed'|'cancelled'} RunStatusValue
 */

export const RunStatus = Object.freeze({
  QUEUED: /** @type {const} */ ('queued'),
  RUNNING: /** @type {const} */ ('running'),
  SUCCEEDED: /** @type {const} */ ('succeeded'),
  FAILED: /** @type {const} */ ('failed'),
  CANCELLED: /** @type {const} */ ('cancelled'),
});

const TERMINAL = new Set(['succeeded', 'failed', 'cancelled']);

/**
 * @typedef {object} ApiError
 * @property {string} code
 * @property {string} message
 * @property {boolean} retryable
 */

/**
 * @typedef {object} RunRecord
 * @property {string} run_id
 * @property {string} container_id
 * @property {RunStatusValue} status
 * @property {string} created_at
 * @property {string|null} [started_at]
 * @property {string|null} [finished_at]
 * @property {boolean} [cancel_requested]
 * @property {object|null} [result]
 * @property {object|null} [receipt]
 * @property {ApiError|null} [error]
 */

/**
 * Mirror of the serve default socket path:
 * $XDG_RUNTIME_DIR/boxlet/serve.sock, else /tmp/boxlet-<uid>/serve.sock.
 * @returns {string}
 */
export function defaultSocketPath() {
  const xdg = process.env.XDG_RUNTIME_DIR;
  if (xdg) return path.join(xdg, 'boxlet', 'serve.sock');
  return `/tmp/boxlet-${typeof process.getuid === 'function' ? process.getuid() : 'unknown'}/serve.sock`;
}

export class BoxletClient {
  /**
   * @param {string} [socketPath]
   * @param {{timeoutMs?: number}} [opts]
   */
  constructor(socketPath, opts = {}) {
    this.socketPath = socketPath ?? defaultSocketPath();
    this.timeoutMs = opts.timeoutMs ?? 30_000;
  }

  /**
   * @param {string} method
   * @param {string} reqPath path + query, e.g. "/runs/x/output?stream=stdout"
   * @param {Buffer|string|null} [body]
   * @param {string} [contentType]
   * @returns {Promise<{status:number, headers:http.IncomingHttpHeaders, body:Buffer}>}
   * @private
   */
  _request(method, reqPath, body = null, contentType = 'application/json') {
    return new Promise((resolve, reject) => {
      const payload = body ?? Buffer.alloc(0);
      const req = http.request(
        {
          socketPath: this.socketPath,
          path: reqPath,
          method,
          headers: {
            'content-type': contentType,
            'content-length': payload.length,
            connection: 'close',
          },
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks = [];
          let total = 0;
          res.on('data', (c) => {
            total += c.length;
            if (total > MAX_RESPONSE_BYTES) {
              req.destroy(
                new BoxletError('response_too_large', 'serve response exceeded limit'),
              );
              return;
            }
            chunks.push(c);
          });
          res.on('end', () =>
            resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }),
          );
          res.on('error', reject);
        },
      );
      req.on('timeout', () =>
        req.destroy(new BoxletError('transport_error', 'request timed out', true)),
      );
      req.on('error', (e) => {
        if (e instanceof BoxletError) return reject(e);
        reject(
          new BoxletError(
            'transport_error',
            `cannot reach boxlet serve at ${this.socketPath}: ${e.message}`,
            true,
          ),
        );
      });
      if (payload.length) req.write(payload);
      req.end();
    });
  }

  /**
   * @param {{status:number, body:Buffer}} res
   * @returns {any} parsed JSON body
   * @private
   */
  _check({ status, body }) {
    let data = null;
    try {
      data = body.length ? JSON.parse(body.toString('utf8')) : null;
    } catch {
      data = null;
    }
    if (status >= 400) {
      const err = data && typeof data === 'object' ? data.error ?? {} : {};
      throw new BoxletError(
        err.code ?? 'internal',
        err.message ?? `HTTP ${status}`,
        Boolean(err.retryable ?? status >= 500),
      );
    }
    return data;
  }

  /**
   * GET /healthz -> {status, backend, workers}
   * @returns {Promise<{status:string, backend:string, workers:number}>}
   */
  async healthz() {
    const res = await this._request('GET', '/healthz');
    return this._check(res);
  }

  /**
   * POST /runs -> RunRecord (status "queued")
   * @param {string} bundle path to OCI bundle dir
   * @param {{id?: string, policy?: object, timeout_secs?: number}} [opts]
   * @returns {Promise<RunRecord>}
   */
  async submitRun(bundle, opts = {}) {
    /** @type {Record<string, unknown>} */
    const body = { bundle };
    if (opts.id !== undefined) body.id = opts.id;
    if (opts.policy !== undefined) body.policy = opts.policy;
    if (opts.timeout_secs !== undefined) body.timeout_secs = opts.timeout_secs;
    const res = await this._request('POST', '/runs', JSON.stringify(body));
    return /** @type {RunRecord} */ (this._check(res));
  }

  /**
   * GET /runs/{id}
   * @param {string} runId
   * @returns {Promise<RunRecord>}
   */
  async getRun(runId) {
    const res = await this._request('GET', `/runs/${encodeURIComponent(runId)}`);
    return /** @type {RunRecord} */ (this._check(res));
  }

  /**
   * DELETE /runs/{id}
   * @param {string} runId
   * @returns {Promise<RunRecord>}
   */
  async cancelRun(runId) {
    const res = await this._request('DELETE', `/runs/${encodeURIComponent(runId)}`);
    return /** @type {RunRecord} */ (this._check(res));
  }

  /**
   * GET /runs/{id}/output?stream=stdout|stderr -> raw bytes
   * @param {string} runId
   * @param {'stdout'|'stderr'} [stream]
   * @returns {Promise<Buffer>}
   */
  async output(runId, stream = 'stdout') {
    if (stream !== 'stdout' && stream !== 'stderr') {
      throw new Error("stream must be 'stdout' or 'stderr'");
    }
    const res = await this._request(
      'GET',
      `/runs/${encodeURIComponent(runId)}/output?stream=${stream}`,
      null,
      'application/octet-stream',
    );
    if (res.status >= 400) this._check(res); // throws BoxletError
    return res.body;
  }

  /**
   * GET /runs/{id}/artifacts -> diff/snapshot/receipt refs
   * @param {string} runId
   * @returns {Promise<object>}
   */
  async artifacts(runId) {
    const res = await this._request(
      'GET',
      `/runs/${encodeURIComponent(runId)}/artifacts`,
    );
    return this._check(res);
  }

  /**
   * Poll GET /runs/{id} until a terminal status or timeout.
   * @param {string} runId
   * @param {{timeoutMs?: number, pollIntervalMs?: number}} [opts]
   * @returns {Promise<RunRecord>}
   */
  async wait(runId, opts = {}) {
    const timeoutMs = opts.timeoutMs ?? 300_000;
    const pollIntervalMs = opts.pollIntervalMs ?? 100;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const record = await this.getRun(runId);
      if (TERMINAL.has(record.status)) return record;
      if (Date.now() >= deadline) {
        throw new BoxletError(
          'wait_timeout',
          `run '${runId}' still ${record.status} after ${timeoutMs}ms`,
          true,
        );
      }
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }
  }
}

// JSON-RPC error codes used by serve.rs.
const RPC_PARSE_ERROR = -32700;
const RPC_INVALID_REQUEST = -32600;
const RPC_METHOD_NOT_FOUND = -32601;
const RPC_INVALID_PARAMS = -32602;
const RPC_SERVER_ERROR = -32000;
const RPC_NOT_FOUND = -32004;

const DEFAULT_STDIO_COMMAND = ['boxlet', 'serve', '--stdio'];

/**
 * Line-delimited JSON-RPC 2.0 client over a spawned `boxlet serve --stdio`
 * subprocess (ADR-015/ADR-021) — the embed/parity transport for agent
 * harnesses. Notifications receive no response.
 */
export class StdioClient {
  /**
   * @param {string[]} [command] argv, default ['boxlet','serve','--stdio']
   */
  constructor(command) {
    const argv = command ?? DEFAULT_STDIO_COMMAND;
    this._argv = argv;
    this._proc = spawn(argv[0], argv.slice(1), {
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    this._nextId = 0;
    this._pending = new Map();
    const failAll = (e) => {
      for (const slot of this._pending.values()) {
        if (slot.timer) clearTimeout(slot.timer);
        slot.reject(e);
      }
      this._pending.clear();
    };
    this._proc.on('error', (e) =>
      failAll(
        new BoxletError(
          'transport_error',
          `stdio serve failed: ${e.message}`,
          false,
        ),
      ),
    );
    this._proc.on('exit', () =>
      failAll(
        new BoxletError('transport_error', 'stdio serve process exited', false),
      ),
    );
    this._rl = readline.createInterface({ input: this._proc.stdout });
    this._rl.on('line', (line) => this._onLine(line));
  }

  /** @param {string} line */
  _onLine(line) {
    const trimmed = line.trim();
    if (!trimmed) return;
    /** @type {any} */
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      return;
    }
    const rid = msg.id;
    if (typeof rid !== 'number') return; // notification or unknown id
    const slot = this._pending.get(rid);
    if (!slot) return;
    this._pending.delete(rid);
    if (slot.timer) clearTimeout(slot.timer);
    slot.resolve(msg);
  }

  /**
   * @param {string} method
   * @param {Record<string, unknown>} [params]
   * @returns {Promise<any>}
   * @private
   */
  _rpc(method, params) {
    if (!this._proc.stdin) {
      return Promise.reject(
        new BoxletError('transport_error', 'StdioClient not started', false),
      );
    }
    const rid = ++this._nextId;
    /** @type {{resolve: Function, reject: Function, timer?: NodeJS.Timeout}} */
    const slot = {};
    const promise = new Promise((resolve, reject) => {
      slot.resolve = resolve;
      slot.reject = reject;
    });
    slot.timer = setTimeout(() => {
      this._pending.delete(rid);
      slot.reject(
        new BoxletError(
          'transport_error',
          `timed out waiting for response to '${method}'`,
          true,
        ),
      );
    }, 60_000);
    slot.timer.unref();
    this._pending.set(rid, slot);
    /** @type {Record<string, unknown>} */
    const request = { jsonrpc: '2.0', id: rid, method };
    if (params !== undefined) request.params = params;
    try {
      this._proc.stdin.write(JSON.stringify(request) + '\n');
    } catch (e) {
      clearTimeout(slot.timer);
      this._pending.delete(rid);
      return Promise.reject(
        new BoxletError(
          'transport_error',
          `stdio serve pipe broken: ${e.message}`,
          false,
        ),
      );
    }
    return promise.then((msg) => {
      if (msg && typeof msg === 'object' && 'error' in msg) {
        const err = /** @type {any} */ (msg).error ?? {};
        const message = String(err.message ?? '');
        const idx = message.indexOf(': ');
        const code = idx > 0 ? message.slice(0, idx) : '';
        const detail = idx > 0 ? message.slice(idx + 2) : message;
        const mapped =
          code && /^[a-z0-9_]+$/.test(code)
            ? code
            : {
                [RPC_PARSE_ERROR]: 'invalid_request',
                [RPC_INVALID_REQUEST]: 'invalid_request',
                [RPC_METHOD_NOT_FOUND]: 'method_not_found',
                [RPC_INVALID_PARAMS]: 'invalid_request',
                [RPC_SERVER_ERROR]: 'internal',
                [RPC_NOT_FOUND]: 'run_not_found',
              }[err.code] ?? 'internal';
        throw new BoxletError(mapped, detail || message, false);
      }
      return msg && typeof msg === 'object' ? msg.result : msg;
    });
  }

  /**
   * run.submit
   * @param {string} bundle
   * @param {{id?: string, policy?: object, timeout_secs?: number}} [opts]
   * @returns {Promise<RunRecord>}
   */
  async submitRun(bundle, opts = {}) {
    /** @type {Record<string, unknown>} */
    const params = { bundle };
    if (opts.id !== undefined) params.id = opts.id;
    if (opts.policy !== undefined) params.policy = opts.policy;
    if (opts.timeout_secs !== undefined) params.timeout_secs = opts.timeout_secs;
    return /** @type {RunRecord} */ (await this._rpc('run.submit', params));
  }

  /**
   * run.get
   * @param {string} runId
   * @returns {Promise<RunRecord>}
   */
  async getRun(runId) {
    return /** @type {RunRecord} */ (
      await this._rpc('run.get', { run_id: runId })
    );
  }

  /**
   * run.cancel
   * @param {string} runId
   * @returns {Promise<RunRecord>}
   */
  async cancelRun(runId) {
    return /** @type {RunRecord} */ (
      await this._rpc('run.cancel', { run_id: runId })
    );
  }

  /** Terminate the subprocess and close pipes. */
  close() {
    try {
      this._rl?.close();
    } catch {
      /* ignore */
    }
    try {
      this._proc.stdin?.end();
      this._proc.stdin?.destroy();
      this._proc.stdout?.destroy();
      this._proc.stderr?.destroy();
    } catch {
      /* ignore */
    }
    if (this._proc.exitCode === null) {
      this._proc.kill('SIGTERM');
      setTimeout(() => {
        try {
          if (this._proc.exitCode === null) this._proc.kill('SIGKILL');
        } catch {
          /* ignore */
        }
      }, 2000).unref();
    }
  }
}

// -- verify helpers (ADR-020/ADR-021) ---------------------------------------
// These shell out to the boxlet binary so signature verification always
// uses the canonical implementation — no ported crypto in the SDK.

/**
 * @param {string[]} argv
 * @returns {Promise<any>} parsed JSON stdout
 * @private
 */
async function boxletJson(argv) {
  const bin = process.env.BOXLET_BIN;
  const cmd = bin ?? 'boxlet';
  /** @type {string} */
  let stdout;
  try {
    const res = await execFileAsync(cmd, argv, {
      timeout: 120_000,
      maxBuffer: 16 * 1024 * 1024,
    });
    stdout = res.stdout;
  } catch (e) {
    // verify commands exit non-zero when the artifact is invalid — the
    // JSON report on stdout is still authoritative.
    const err = /** @type {any} */ (e);
    if (typeof err.stdout === 'string' && err.stdout.trim()) {
      stdout = err.stdout;
    } else if (err && err.code === 'ENOENT') {
      throw new BoxletError(
        'transport_error',
        'boxlet binary not found on PATH (set BOXLET_BIN)',
        false,
      );
    } else {
      throw new BoxletError(
        'transport_error',
        `boxlet verify failed: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
  }
  try {
    return JSON.parse(stdout);
  } catch (e) {
    throw new BoxletError(
      'protocol_error',
      `boxlet verify produced non-JSON output: ${stdout.slice(0, 200)}`,
    );
  }
}

/**
 * Run `boxlet template-verify --json`.
 * @param {string} template path to boxlet-template/v1 JSON
 * @param {{bundle?: string, keyFingerprint?: string}} [opts]
 * @returns {Promise<{valid: boolean, template: string, checks: Array<{name:string, ok:boolean, detail:string}>}>}
 */
export function verifyTemplate(template, opts = {}) {
  /** @type {string[]} */
  const argv = ['template-verify', template, '--json'];
  if (opts.bundle !== undefined) argv.push('--bundle', opts.bundle);
  if (opts.keyFingerprint !== undefined) {
    argv.push('--key-fingerprint', opts.keyFingerprint);
  }
  return boxletJson(argv);
}

/**
 * Run `boxlet verify --json`.
 * @param {string} receipt path to boxlet-receipt/v1 JSON
 * @param {{ledger?: string, checkpoint?: string, keyFingerprint?: string}} [opts]
 * @returns {Promise<{receipt_id: string, valid: boolean, checks: Array<{name:string, ok:boolean, detail:string}>}>}
 */
export function verifyReceipt(receipt, opts = {}) {
  /** @type {string[]} */
  const argv = ['verify', receipt, '--json'];
  if (opts.ledger !== undefined) argv.push('--ledger', opts.ledger);
  if (opts.checkpoint !== undefined) argv.push('--checkpoint', opts.checkpoint);
  if (opts.keyFingerprint !== undefined) {
    argv.push('--key-fingerprint', opts.keyFingerprint);
  }
  return boxletJson(argv);
}

/**
 * Run a boxlet subcommand that emits no JSON; resolves on exit 0.
 * @param {string[]} argv
 * @returns {Promise<void>}
 * @private
 */
async function boxletOk(argv) {
  const bin = process.env.BOXLET_BIN;
  const cmd = bin ?? 'boxlet';
  try {
    await execFileAsync(cmd, argv, {
      timeout: 120_000,
      maxBuffer: 16 * 1024 * 1024,
    });
  } catch (e) {
    const err = /** @type {any} */ (e);
    if (err && err.code === 'ENOENT') {
      throw new BoxletError(
        'transport_error',
        'boxlet binary not found on PATH (set BOXLET_BIN)',
        false,
      );
    }
    const detail =
      typeof err?.stderr === 'string' && err.stderr.trim()
        ? err.stderr.trim()
        : err instanceof Error
          ? err.message
          : String(e);
    throw new BoxletError('execution_failed', `boxlet ${argv[0]} failed: ${detail}`);
  }
}

/**
 * Run `boxlet template-compose --base <base> --delta <delta> -o <out>`.
 * Layers the delta template over the base (ADR-020 base+delta); the CLI
 * signature-verifies both inputs first. Output is unsigned pending
 * `template-sign`.
 * @param {string} base path to base boxlet-template/v1 JSON
 * @param {string} delta path to delta boxlet-template/v1 JSON
 * @param {string} out output path for the composed template
 * @returns {Promise<string>} the output path
 */
export function composeTemplates(base, delta, out) {
  return boxletOk([
    'template-compose',
    '--base',
    base,
    '--delta',
    delta,
    '-o',
    out,
  ]).then(() => out);
}

/**
 * Run `boxlet template-index <dir> --json`.
 * @param {string} directory directory containing *.json template files
 * @returns {Promise<{schema: string, generated_at_unix_ms: number, dir: string, templates: Array<{name: string, file: string, sha256: string, parsed: boolean, valid: boolean, key_id: string | null, failed_checks: string[]}>}>}
 */
export function buildTemplateIndex(directory) {
  return boxletJson(['template-index', directory, '--json']);
}

/**
 * Run `boxlet snapshot-gc --dir <dir> --json`.
 * @param {string} directory snapshot base directory
 * @param {{olderThan?: number, maxCount?: number, maxBytes?: number, keep?: string[], dryRun?: boolean}} [opts]
 * @returns {Promise<{scanned: number, removed: string[], freed_bytes: number, errors: string[], dry_run: boolean}>}
 */
export function gcSnapshots(directory, opts = {}) {
  /** @type {string[]} */
  const argv = ['snapshot-gc', '--dir', directory, '--json'];
  if (opts.olderThan !== undefined) argv.push('--older-than', String(opts.olderThan));
  if (opts.maxCount !== undefined) argv.push('--max-count', String(opts.maxCount));
  if (opts.maxBytes !== undefined) argv.push('--max-bytes', String(opts.maxBytes));
  for (const k of opts.keep ?? []) argv.push('--keep', k);
  if (opts.dryRun) argv.push('--dry-run');
  return boxletJson(argv);
}

