import { afterAll, describe } from 'vitest';
import { testTool } from '@leyyo/core/testing';
import { scanners } from '@leyyo/scanner';
import { scannerSuite } from '@leyyo/scanner/testing/suite';
import { ScannerClamav } from '@leyyo/scanner-clamav';

// The shared driver tests against a real clamd, run when SCANNER_CLAMAV_HOST is set (ly-clamav of
// the leyyo catalog: localhost, port 33310); skipped otherwise (dsr.7.1).
const env = testTool.envOf('SCANNER_CLAMAV');
const host = env['host'];
const port = env['port'];

afterAll(() => {
  scanners.$testReset();
});

describe.skipIf(host === undefined)('clamd server', () => {
  scannerSuite({
    attach: (name) =>
      ScannerClamav.create(name)
        .configure({
          host: host ?? 'localhost',
          ...(port === undefined ? {} : { port: Number(port) }),
        })
        .attach(),
    timeoutMs: 30_000,
  });
});
