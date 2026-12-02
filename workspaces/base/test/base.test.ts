import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { connections } from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  ScannerHost,
  scanners,
  ScannerSystemError,
  ScannerUnavailableError,
  type ScanFinding,
} from '@leyyo/scanner';
import { FakeScanner, fakeLibraryError, streamOf } from './fake.ts';

afterEach(() => {
  connections.$testReset();
  scanners.$testReset();
});

/** An opened fake scanner. */
async function opened(name = 'main'): Promise<FakeScanner> {
  const scanner = FakeScanner.create(name).configure({}).attach();
  await scanner.connect();
  return scanner;
}

describe('setup', () => {
  test('[scanner-t7] .configure() is called once and is required', () => {
    assert.equal(
      testTool.codeOf(() => FakeScanner.create('a').configure({}).configure({})),
      'leyyo.core.setup.repeated-option',
    );
    assert.equal(
      testTool.codeOf(() => FakeScanner.create('b').attach()),
      'leyyo.scanner.missing-options',
    );
  });

  test('[scanner-t8] the options are read when the connection opens; native exists once open', async () => {
    const scanner = FakeScanner.create().configure({ timeoutMs: 5 }).attach();
    assert.equal(
      testTool.codeOf(() => scanner.native),
      'leyyo.scanner.not-open',
    );
    await scanner.connect();
    testMatch.same(scanner.options, { timeoutMs: 5 });
  });
});

describe('scan', () => {
  test('[scanner-t9] a closed connection fails with ScannerUnavailableError', async () => {
    const scanner = FakeScanner.create().configure({}).attach();
    await assert.rejects(scanner.scan(new Uint8Array([1])), ScannerUnavailableError);
    await assert.rejects(scanner.ping(), ScannerUnavailableError);
  });

  test('[scanner-t10] an error of the library is mapped with the connection and the operation', async () => {
    const scanner = await opened('mapped');
    scanner.native.next = fakeLibraryError('other', 'boom');
    const error = await testTool.rejectionOf(scanner.scan(new Uint8Array([1])));
    assert.ok(error instanceof ScannerSystemError);
    testMatch.like(error.params, { connection: 'mapped', op: 'scan' });
  });

  test('[scanner-t11] fails closed: an unknown verdict is an error, threats under clean make it infected', async () => {
    const scanner = await opened();
    scanner.native.next = { verdict: 'unknown', threats: [] } as unknown as ScanFinding;
    const error = await testTool.rejectionOf(scanner.scan(new Uint8Array([1])));
    assert.ok(error instanceof ScannerSystemError);
    assert.equal(error.params['reason'], 'unknown-verdict');
    scanner.native.next = { verdict: 'clean', threats: ['Found', 'Found'] };
    testMatch.same(await scanner.scan(new Uint8Array([1])), {
      verdict: 'infected',
      threats: ['Found'],
      engines: ['main'],
    });
  });

  test('[scanner-t12] refuses what is not bytes or a stream of bytes', async () => {
    const scanner = await opened();
    assert.equal(
      await testTool.rejectionCodeOf(() => scanner.scan('text' as unknown as Uint8Array)),
      'leyyo.scanner.invalid-source',
    );
    assert.equal(
      await testTool.rejectionCodeOf(() => scanner.scan(streamOf('text'))),
      'leyyo.scanner.invalid-chunk',
    );
  });

  test('[scanner-t107] a scanner connection is outbound: the static direction of its class, given to connections', async () => {
    const scanner = FakeScanner.create('out').configure({}).attach();
    assert.equal(scanner.direction, 'outbound');
    const host = new ScannerHost();
    await host.connect();
    assert.equal(connections.find('scanner', 'out')?.direction, 'outbound');
    await host.close();
  });

  test('[scanner-t13] an error of the caller stream comes back as it is and leaves the connection up', async () => {
    const scanner = FakeScanner.create('up').configure({}).optional().attach();
    const host = new ScannerHost();
    await host.connect();
    const broken = new Error('disk read failed');
    // eslint-disable-next-line @typescript-eslint/require-await -- an async iterable that fails
    async function* failing(): AsyncGenerator<Uint8Array> {
      yield new Uint8Array([1]);
      throw broken;
    }
    assert.equal(await testTool.rejectionOf(scanner.scan(failing())), broken);
    assert.equal(connections.find('scanner', 'up')?.isUp, true);
    assert.equal(await scanner.scan(new Uint8Array([1])).then((r) => r.verdict), 'clean');
    await host.close();
  });
});
