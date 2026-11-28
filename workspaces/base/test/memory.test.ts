import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch, testTool } from '@leyyo/core/testing';
import { scanners } from '@leyyo/scanner';
import { EICAR, EICAR_THREAT, ScannerMemory } from '@leyyo/scanner/testing';
import { scannerSuite } from '@leyyo/scanner/testing/suite';

// The shared driver tests, run against the memory scanner (prv.6.8), its stored objects too.
let suiteScanner: ScannerMemory | undefined;
scannerSuite({
  attach: (name) => (suiteScanner = ScannerMemory.create(name).configure({}).attach()),
  objects: {
    bucket: 'suite',
    put: (object, content) => {
      suiteScanner?.putObject(object, content);
      return Promise.resolve();
    },
  },
});

describe('memory scanner', () => {
  afterEach(() => {
    scanners.$testReset();
  });

  test('[scanner-t14] takes options only, never a config source (dsr.6.1)', () => {
    assert.equal(
      testTool.codeOf(() =>
        ScannerMemory.create('cfg').configure('leyyo.scanner.NoConfig').attach(),
      ),
      'leyyo.core.config.no-config',
    );
  });

  test('[scanner-t15] finds the EICAR string inside other content and counts its scans', async () => {
    const scanner = ScannerMemory.create('inside').configure({}).attach();
    await scanner.connect();
    const content = new TextEncoder().encode(`header\n${EICAR}\nfooter`);
    testMatch.same(await scanner.scan(content), {
      verdict: 'infected',
      threats: [EICAR_THREAT],
      engines: ['inside'],
    });
    assert.equal(scanner.native.scans, 1);
    await scanner.close();
  });
});
