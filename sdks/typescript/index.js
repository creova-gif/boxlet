// boxlet-client: Node SDK for the boxlet serve API (ADR-015/ADR-021).
// HTTP/1.1 over a Unix domain socket — zero dependencies, Node >= 18.

import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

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
