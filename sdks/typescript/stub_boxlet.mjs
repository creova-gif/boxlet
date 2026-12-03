#!/usr/bin/env node
// Stub `boxlet` binary for verify-helper tests: echoes canned JSON.
// Records argv to $BOXLET_STUB_LOG when set.
import { appendFileSync } from 'node:fs';

const argv = process.argv.slice(2);
if (process.env.BOXLET_STUB_LOG) {
  appendFileSync(process.env.BOXLET_STUB_LOG, JSON.stringify(argv) + '\n');
}

let out;
if (argv[0] === 'template-verify') {
  out = {
    valid: true,
    template: 'stub',
    checks: [{ name: 'schema', ok: true, detail: 'boxlet-template/v1' }],
  };
} else if (argv[0] === 'verify') {
  out = {
    receipt_id: 'rcpt_test',
    valid: false,
    checks: [{ name: 'signature', ok: false, detail: 'bad sig' }],
  };
} else {
  process.stderr.write(`stub: unexpected argv ${JSON.stringify(argv)}\n`);
  process.exit(2);
}
process.stdout.write(JSON.stringify(out) + '\n');
// Mirror real verify: exit non-zero when invalid.
process.exit(out.valid ? 0 : 1);
