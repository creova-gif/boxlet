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
} else if (argv[0] === 'template-compose') {
  process.stdout.write("composed template 'delta' -> composed.json\n");
  process.exit(0);
} else if (argv[0] === 'snapshot-gc') {
  out = {
    scanned: 3,
    removed: ['old-snap'],
    freed_bytes: 4096,
    errors: [],
    dry_run: argv.includes('--dry-run'),
  };
} else if (argv[0] === 'template-index') {
  process.stdout.write(
    JSON.stringify({
      schema: 'boxlet-template-index/v1',
      generated_at_unix_ms: 0,
      dir: argv[1] ?? 'registry',
      templates: [
        {
          name: 'stub',
          file: 'a.json',
          sha256: '00',
          parsed: true,
          valid: true,
          key_id: null,
          failed_checks: [],
        },
      ],
    }) + '\n',
  );
  process.exit(0);
} else {
  process.stderr.write(`stub: unexpected argv ${JSON.stringify(argv)}\n`);
  process.exit(2);
}
process.stdout.write(JSON.stringify(out) + '\n');
// Mirror real verify: exit non-zero only when the report says invalid.
process.exit(out.valid === false ? 1 : 0);
