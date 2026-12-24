import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { connections, errorTexts } from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  ScannerHost,
  ScannerQuotaError,
  scanners,
  ScannerSystemError,
  ScannerTimeoutError,
  ScannerUnavailableError,
  ScanTooLargeError,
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

  test('[scanner-t129] a failed scan answers a caller with no connection, driver or raw reply, while the service reads them', async () => {
    const scanner = await opened('uploads');
    scanner.native.next = fakeLibraryError('timeout', 'slow');
    const slow = await testTool.rejectionOf(scanner.scan(new Uint8Array([1])));
    assert.ok(slow instanceof ScannerTimeoutError);
    testMatch.like(slow.params, { connection: 'uploads', driver: scanner.tech, op: 'scan' });
    assert.ok(slow.message.includes('uploads'));
    const json = slow.toPublicJSON();
    assert.deepEqual(json.params, { op: 'scan' });
    assert.equal(json.message, 'Scanner did not answer in time (scan)');
    assert.equal(errorTexts.localize(slow), json.message);
    // As clamd's client builds it for content past StreamMaxLength (413).
    const large = new ScanTooLargeError({ connection: 'uploads', driver: 'clamav', op: 'scan' });
    assert.equal(large.toPublicJSON().message, 'The content is too large for the scanner (scan)');
    assert.equal(errorTexts.localize(large), large.toPublicJSON().message);
  });

  test('[scanner-t130] every error class of the package keeps the connection, the driver and the raw reply out of an answer', () => {
    const params = {
      connection: 'main',
      driver: 'clamav',
      answer: 'INSTREAM size limit exceeded. ERROR',
      op: 'scan',
      reason: 'unexpected-answer',
    };
    for (const cls of [
      ScannerQuotaError,
      ScannerSystemError,
      ScannerTimeoutError,
      ScannerUnavailableError,
      ScanTooLargeError,
    ]) {
      const error = new cls(params);
      assert.deepEqual(
        error.toPublicJSON().params,
        { op: 'scan', reason: 'unexpected-answer' },
        cls.name,
      );
      assert.equal(error.params['connection'], 'main', cls.name);
      assert.equal(error.params['answer'], params.answer, cls.name);
    }
  });
});

describe('dependencies', () => {
  test('[scanner-t123] @leyyo/scanner never depends on @leyyo/app-infra: no entry in package.json, no import in src', () => {
    const root = fileURLToPath(new URL('..', import.meta.url));
    const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as Record<
      string,
      unknown
    >;
    for (const section of [
      'dependencies',
      'devDependencies',
      'peerDependencies',
      'optionalDependencies',
    ]) {
      const names = Object.keys((manifest[section] as Record<string, string> | undefined) ?? {});
      assert.ok(!names.includes('@leyyo/app-infra'), section);
    }
    const sources = readdirSync(join(root, 'src'), { recursive: true, encoding: 'utf8' }).filter(
      (f) => f.endsWith('.ts'),
    );
    assert.ok(sources.length > 0);
    for (const file of sources) {
      assert.ok(!readFileSync(join(root, 'src', file), 'utf8').includes('@leyyo/app-infra'), file);
    }
  });
});
