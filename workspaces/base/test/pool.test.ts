import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch, testTool } from '@leyyo/core/testing';
import { scanners, ScannerTimeoutError } from '@leyyo/scanner';
import { FakeScanner, fakeLibraryError, OtherScanner, streamOf } from './fake.ts';

afterEach(() => {
  scanners.$testReset();
});

/** Attaches and opens fake scanners of these names. */
async function open(...names: string[]): Promise<FakeScanner[]> {
  const list = names.map((n) => FakeScanner.create(n).configure({}).attach());
  await Promise.all(list.map((s) => s.connect()));
  return list;
}

describe('pool', () => {
  test('[scanner-t17] gets a connection typed by its class, and checks the class', () => {
    const main = FakeScanner.create().configure({}).attach();
    assert.equal(scanners.get(FakeScanner), main);
    assert.equal(
      testTool.codeOf(() => scanners.get(OtherScanner)),
      'leyyo.scanner.wrong-class',
    );
  });
});

describe('scan of every connection', () => {
  test('[scanner-t18] without a connection it is a developer error, never clean', async () => {
    assert.equal(
      await testTool.rejectionCodeOf(() => scanners.scan(new Uint8Array([1]))),
      'leyyo.scanner.none-attached',
    );
  });

  test('[scanner-t19] all clean: clean, with every engine in the order they were attached', async () => {
    const [a, b] = await open('first', 'second');
    const result = await scanners.scan(new Uint8Array([1, 2]));
    testMatch.same(result, { verdict: 'clean', threats: [], engines: ['first', 'second'] });
    assert.equal(a?.native.read, 2);
    assert.equal(b?.native.read, 2);
  });

  test('[scanner-t20] one infected makes it infected; the threats are united, once each', async () => {
    const [a, b, c] = await open('first', 'second', 'third');
    if (a === undefined || b === undefined || c === undefined) {
      assert.fail('three scanners');
    }
    a.native.next = { verdict: 'infected', threats: ['Win.Test.EICAR_HDB-1'] };
    c.native.next = { verdict: 'infected', threats: ['Win.Test.EICAR_HDB-1', 'Other'] };
    const result = await scanners.scan(new Uint8Array([1]));
    testMatch.same(result, {
      verdict: 'infected',
      threats: ['Win.Test.EICAR_HDB-1', 'Other'],
      engines: ['first', 'second', 'third'],
    });
  });

  test('[scanner-t21] one failing fails the scan with its error (fail closed)', async () => {
    const [, b] = await open('first', 'second');
    if (b === undefined) {
      assert.fail('two scanners');
    }
    b.native.next = fakeLibraryError('timeout', 'slow');
    await assert.rejects(scanners.scan(new Uint8Array([1])), ScannerTimeoutError);
  });

  test('[scanner-t22] a stream goes to the only connection, read to its end', async () => {
    const [a] = await open('only');
    const result = await scanners.scan(streamOf(new Uint8Array([1, 2]), new Uint8Array([3])));
    testMatch.same(result, { verdict: 'clean', threats: [], engines: ['only'] });
    assert.equal(a?.native.read, 3);
  });

  test('[scanner-t23] a stream with several connections is a developer error', async () => {
    await open('first', 'second');
    assert.equal(
      await testTool.rejectionCodeOf(() => scanners.scan(streamOf(new Uint8Array([1])))),
      'leyyo.scanner.stream-to-many',
    );
  });
});
