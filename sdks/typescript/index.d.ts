// Type declarations for @boxlet/client (mirrors index.js JSDoc).

export type RunStatusValue = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';

export declare const RunStatus: Readonly<{
  QUEUED: 'queued';
  RUNNING: 'running';
  SUCCEEDED: 'succeeded';
  FAILED: 'failed';
  CANCELLED: 'cancelled';
}>;

export interface ApiError {
  code: string;
  message: string;
  retryable: boolean;
}

export interface RunRecord {
  run_id: string;
  container_id: string;
  status: RunStatusValue;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  cancel_requested?: boolean;
  result?: Record<string, unknown> | null;
  receipt?: Record<string, unknown> | null;
  error?: ApiError | null;
}

export declare class BoxletError extends Error {
  code: string;
  retryable: boolean;
  constructor(code: string, message: string, retryable?: boolean);
}

export declare function defaultSocketPath(): string;

export interface Healthz {
  status: string;
  backend: string;
  workers: number;
}

export interface SubmitRunOptions {
  id?: string;
  policy?: Record<string, unknown>;
  timeout_secs?: number;
}

export interface WaitOptions {
  timeoutMs?: number;
  pollIntervalMs?: number;
}

export declare class BoxletClient {
  constructor(socketPath?: string, opts?: { timeoutMs?: number });
  readonly socketPath: string;
  readonly timeoutMs: number;

  healthz(): Promise<Healthz>;
  submitRun(bundle: string, opts?: SubmitRunOptions): Promise<RunRecord>;
  getRun(runId: string): Promise<RunRecord>;
  cancelRun(runId: string): Promise<RunRecord>;
  output(runId: string, stream?: 'stdout' | 'stderr'): Promise<Buffer>;
  artifacts(runId: string): Promise<Record<string, unknown>>;
  wait(runId: string, opts?: WaitOptions): Promise<RunRecord>;
}

/** Line-delimited JSON-RPC 2.0 client over `boxlet serve --stdio`. */
export declare class StdioClient {
  constructor(command?: string[]);
  submitRun(bundle: string, opts?: SubmitRunOptions): Promise<RunRecord>;
  getRun(runId: string): Promise<RunRecord>;
  cancelRun(runId: string): Promise<RunRecord>;
  close(): void;
}

export interface VerifyCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface TemplateVerifyReport {
  valid: boolean;
  template: string;
  checks: VerifyCheck[];
}

export interface ReceiptVerifyReport {
  receipt_id: string;
  valid: boolean;
  checks: VerifyCheck[];
}

export declare function verifyTemplate(
  template: string,
  opts?: { bundle?: string; keyFingerprint?: string },
): Promise<TemplateVerifyReport>;

export declare function verifyReceipt(
  receipt: string,
  opts?: { ledger?: string; checkpoint?: string; keyFingerprint?: string },
): Promise<ReceiptVerifyReport>;

export interface TemplateIndexEntry {
  name: string;
  file: string;
  sha256: string;
  parsed: boolean;
  valid: boolean;
  key_id: string | null;
  failed_checks: string[];
}

export interface TemplateIndex {
  schema: string;
  generated_at_unix_ms: number;
  dir: string;
  templates: TemplateIndexEntry[];
}

export declare function composeTemplates(
  base: string,
  delta: string,
  out: string,
): Promise<string>;

export declare function buildTemplateIndex(
  directory: string,
): Promise<TemplateIndex>;

export interface GcReport {
  scanned: number;
  removed: string[];
  freed_bytes: number;
  errors: string[];
  dry_run: boolean;
}

export declare function gcSnapshots(
  directory: string,
  opts?: {
    olderThan?: number;
    maxCount?: number;
    maxBytes?: number;
    keep?: string[];
    dryRun?: boolean;
  },
): Promise<GcReport>;
