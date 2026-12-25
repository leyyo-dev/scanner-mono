import { afterAll, afterEach, beforeAll, beforeEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  config,
  connections,
  DeveloperError,
  logger,
  registry,
  Sealed,
  transportPolicy,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  scanners,
  ScannerSystemError,
  ScannerTimeoutError,
  ScannerUnavailableError,
  ScanTooLargeError,
} from '@leyyo/scanner';
import {
  SCANNER_CLAMAV_CONFIG,
  ScannerClamav,
  ScannerClamavConfig,
  type ScannerClamavOptions,
} from '@leyyo/scanner-clamav';
import { closedPort, startFakeClamd, type FakeClamd } from './fake-clamd.ts';

const bytesOf = (text: string): Uint8Array => new TextEncoder().encode(text);

/** The content as a stream of these chunks. */
async function* streamOf(...chunks: Uint8Array[]): AsyncGenerator<Uint8Array> {
  for (const chunk of chunks) {
    await Promise.resolve();
    yield chunk;
  }
}

let clamd: FakeClamd;

beforeAll(async () => {
  clamd = await startFakeClamd();
});

afterAll(async () => {
  await clamd.close();
});

afterEach(() => {
  clamd.behaviour = {};
  clamd.commands.length = 0;
  clamd.streams.length = 0;
  connections.$testReset();
  scanners.$testReset();
  config.$testReset();
});

/** An opened ClamAV connection to the fake clamd. */
async function opened(options: Partial<ScannerClamavOptions> = {}): Promise<ScannerClamav> {
  const scanner = ScannerClamav.create()
    .configure({ host: '127.0.0.1', port: clamd.port, ...options })
    .attach();
  await scanner.connect();
  return scanner;
}

describe('scans against a fake clamd', () => {
  test('[scanner-t29] opening pings clamd; clean content is clean', async () => {
    const scanner = await opened();
    assert.deepEqual(clamd.commands, ['zPING']);
    testMatch.same(await scanner.scan(bytesOf('plain text')), {
      verdict: 'clean',
      threats: [],
      engines: ['main'],
    });
    assert.deepEqual(clamd.commands, ['zPING', 'zINSTREAM']);
    assert.equal(clamd.streams[0]?.isEnded, true);
    await scanner.close();
  });

  test('[scanner-t30] FOUND is infected with the name of the threat', async () => {
    const scanner = await opened();
    testMatch.same(await scanner.scan(bytesOf('a VIRUS inside')), {
      verdict: 'infected',
      threats: ['Fake.Virus-1'],
      engines: ['main'],
    });
    await scanner.close();
  });

  test('[scanner-t31] the content is sent in chunks of chunkBytes, never one of length 0, then the end', async () => {
    const scanner = await opened({ chunkBytes: 4 });
    await scanner.scan(bytesOf('0123456789'));
    await scanner.scan(streamOf(bytesOf('abc'), new Uint8Array(0), bytesOf('defghijkl')));
    await scanner.scan(new Uint8Array(0));
    assert.deepEqual(clamd.streams[0]?.chunks, [4, 4, 2]);
    assert.equal(clamd.streams[0].content.toString(), '0123456789');
    assert.deepEqual(clamd.streams[1]?.chunks, [3, 4, 4, 1]);
    assert.equal(clamd.streams[1].content.toString(), 'abcdefghijkl');
    assert.deepEqual(clamd.streams[2]?.chunks, []);
    assert.equal(clamd.streams[2].isEnded, true);
    await scanner.close();
  });

  test('[scanner-t124] a stream is sent while it is read: clamd has a chunk before the next one is read', async () => {
    const scanner = await opened({ chunkBytes: 4 });
    const seen: number[] = [];
    // Each chunk is read only once clamd holds every chunk before it: a driver that collected
    // the stream before sending it would never get past the first one.
    async function* paced(): AsyncGenerator<Uint8Array> {
      for (const [index, part] of ['abcd', 'efgh', 'ijkl'].entries()) {
        await testTool.until(() => (clamd.streams[0]?.chunks.length ?? 0) >= index);
        seen.push(clamd.streams[0]?.chunks.length ?? 0);
        yield bytesOf(part);
      }
    }
    assert.equal((await scanner.scan(paced())).verdict, 'clean');
    assert.deepEqual(seen, [0, 1, 2]);
    assert.equal(clamd.streams[0]?.content.toString(), 'abcdefghijkl');
    await scanner.close();
  });

  test('[scanner-t32] content past the size limit is ScanTooLargeError; the connection stays up', async () => {
    const scanner = ScannerClamav.create('big')
      .configure({ host: '127.0.0.1', port: clamd.port, chunkBytes: 1024 })
      .optional()
      .attach();
    await scanner.connect();
    clamd.behaviour = { maxBytes: 2048 };
    const big = new Uint8Array(64 * 1024).fill(0x61);
    const error = await testTool.rejectionOf(scanner.scan(big));
    assert.ok(error instanceof ScanTooLargeError, String(error));
    testMatch.like(error.params, { connection: 'big', driver: 'clamav', op: 'scan', $status: 413 });
    clamd.behaviour = {};
    assert.equal((await scanner.scan(bytesOf('small'))).verdict, 'clean');
    await scanner.close();
  });

  test('[scanner-t33] a refused port is ScannerUnavailableError when opening and when scanning', async () => {
    const port = await closedPort();
    const scanner = ScannerClamav.create('down').configure({ host: '127.0.0.1', port }).attach();
    const error = await testTool.rejectionOf(scanner.connect());
    assert.ok(error instanceof ScannerUnavailableError, String(error));
    testMatch.like(error.params, { connection: 'down', op: 'connect' });
    const open = await opened();
    await clamd.close();
    await assert.rejects(open.scan(bytesOf('x')), ScannerUnavailableError);
    clamd = await startFakeClamd();
  });

  test('[scanner-t34] an unknown host is ScannerUnavailableError', async () => {
    const scanner = ScannerClamav.create('dns')
      // Off loopback the transport policy wants an exception for clamd's plain TCP.
      .configure({ host: 'clamd.invalid', insecure: { reason: 'an unknown host under test' } })
      .attach();
    await assert.rejects(scanner.connect(), ScannerUnavailableError);
    transportPolicy.$testReset();
  });

  test('[scanner-t132] an address nothing answers on fails within connectTimeoutMs, and a slow scan is not cut by it', async () => {
    // 192.0.2.1 is of TEST-NET-1: no host has it, so the connect hangs or is refused by the network.
    const scanner = ScannerClamav.create('hole')
      .configure({
        host: '192.0.2.1',
        connectTimeoutMs: 100,
        timeoutMs: 60_000,
        insecure: { reason: 'an address without a host under test' },
      })
      .attach();
    const startedAt = Date.now();
    await assert.rejects(scanner.connect(), ScannerUnavailableError);
    assert.ok(Date.now() - startedAt < 2000);
    transportPolicy.$testReset();
    const slow = await opened({ connectTimeoutMs: 100, timeoutMs: 400 });
    clamd.behaviour = { isSilent: true };
    const scanAt = Date.now();
    await assert.rejects(slow.scan(bytesOf('x')), ScannerTimeoutError);
    assert.ok(Date.now() - scanAt >= 390);
    await slow.close();
  });

  test('[scanner-t133] connectTimeoutMs 0 lifts the limit of the connect only, a silent scan still ends', async () => {
    const scanner = await opened({ connectTimeoutMs: 0, timeoutMs: 100 });
    clamd.behaviour = { isSilent: true };
    await assert.rejects(scanner.scan(bytesOf('x')), ScannerTimeoutError);
    await scanner.close();
  });

  test('[scanner-t35] a clamd that does not answer in time is ScannerTimeoutError, never clean', async () => {
    const scanner = await opened({ timeoutMs: 100 });
    clamd.behaviour = { isSilent: true };
    const error = await testTool.rejectionOf(scanner.scan(bytesOf('x')));
    assert.ok(error instanceof ScannerTimeoutError, String(error));
    testMatch.like(error.params, { connection: 'main', op: 'scan', $status: 504 });
    await scanner.close();
  });

  test('[scanner-t36] another answer is ScannerSystemError without the content; a wrong PONG fails the open', async () => {
    const scanner = await opened();
    clamd.behaviour = { answer: () => "stream: Can't allocate memory ERROR" };
    const error = await testTool.rejectionOf(scanner.scan(bytesOf('top-secret-content')));
    assert.ok(error instanceof ScannerSystemError, String(error));
    assert.equal(error.params['answer'], "stream: Can't allocate memory ERROR");
    assert.ok(!JSON.stringify(error.params).includes('top-secret-content'));
    assert.ok(!error.message.includes('top-secret-content'));
    await scanner.close();
    clamd.behaviour = { pong: 'NOPE' };
    const other = ScannerClamav.create('other')
      .configure({ host: '127.0.0.1', port: clamd.port })
      .attach();
    await assert.rejects(other.connect(), ScannerSystemError);
  });

  test('[scanner-t125] the content reaches no log line and no error, whatever the scan ends with', async () => {
    const lines = logger.$testCapture();
    try {
      const scanner = await opened({ chunkBytes: 8 });
      const content = 'top-secret-content VIRUS';
      await scanner.scan(bytesOf(content));
      clamd.behaviour = { answer: () => 'stream: odd answer ERROR' };
      const failed = await testTool.rejectionOf(scanner.scan(bytesOf(content)));
      clamd.behaviour = { maxBytes: 8 };
      const tooLarge = await testTool.rejectionOf(scanner.scan(bytesOf(content)));
      clamd.behaviour = {};
      await scanner.close();
      for (const error of [failed, tooLarge]) {
        assert.ok(error instanceof ScannerSystemError || error instanceof ScanTooLargeError);
        logger.error('the scan failed', error);
        const text = `${JSON.stringify(error)} ${JSON.stringify(error.params)} ${error.message}`;
        assert.ok(!text.includes('top-secret'), text);
      }
      assert.ok(lines.length > 0);
      assert.ok(!JSON.stringify(lines).includes('top-secret'));
    } finally {
      logger.$testReset();
    }
  });

  test('[scanner-t37] an error of the caller stream comes back as it is', async () => {
    const scanner = await opened();
    const broken = new Error('upload aborted');
    // eslint-disable-next-line @typescript-eslint/require-await -- an async iterable that fails
    async function* failing(): AsyncGenerator<Uint8Array> {
      yield bytesOf('part');
      throw broken;
    }
    assert.equal(await testTool.rejectionOf(scanner.scan(failing())), broken);
    assert.equal((await scanner.scan(bytesOf('again'))).verdict, 'clean');
    await scanner.close();
  });

  test('[scanner-t38] closing gives up the scans on their way; they fail, never clean', async () => {
    const scanner = await opened();
    clamd.behaviour = { isSilent: true };
    const scan = testTool.rejectionOf(scanner.scan(bytesOf('x')));
    await testTool.until(() => clamd.streams[0]?.isEnded);
    await scanner.close();
    assert.ok((await scan) instanceof ScannerSystemError);
  });

  test('[scanner-t39] a timeout or a chunk size that is not a whole number is a developer error', async () => {
    const scanner = ScannerClamav.create('wrong')
      .configure({ host: '127.0.0.1', port: clamd.port, chunkBytes: 0 })
      .attach();
    assert.equal(
      await testTool.rejectionCodeOf(() => scanner.connect()),
      'leyyo.scanner.clamav.invalid-option',
    );
  });
});

describe('config', () => {
  test('[scanner-t40] main reads SCANNER_CLAMAV_*, another name its own keys, with the defaults of the driver', async () => {
    const main = ScannerClamav.create().configure(SCANNER_CLAMAV_CONFIG).attach();
    const uploads = ScannerClamav.create('uploads').configure(SCANNER_CLAMAV_CONFIG).attach();
    config.load({
      sources: [
        testTool.source({
          SCANNER_CLAMAV_HOST: '127.0.0.1',
          SCANNER_CLAMAV_PORT: String(clamd.port),
          SCANNER_CLAMAV_TIMEOUT_MS: '5000',
          SCANNER_CLAMAV_CHUNK_BYTES: '8',
          SCANNER_CLAMAV_UPLOADS_HOST: 'clamd.example.com',
        }),
      ],
    });
    testMatch.like(main.$leyyo.options(), {
      host: '127.0.0.1',
      port: clamd.port,
      timeoutMs: 5000,
      chunkBytes: 8,
    });
    testMatch.like(uploads.$leyyo.options(), { host: 'clamd.example.com' });
    assert.equal(uploads.$leyyo.options().port, undefined);
    await main.connect();
    await main.scan(bytesOf('0123456789'));
    assert.deepEqual(clamd.streams[0]?.chunks, [8, 2]);
    await main.close();
  });

  test('[scanner-t41] the host, the port and the exception are sealed; the timeout and the chunk size stay open', () => {
    const sealed = registry
      .decoratorsOf(ScannerClamavConfig, { def: registry.get(Sealed) })
      .map((e) => e.member)
      .sort();
    testMatch.same(sealed, ['host', 'insecure', 'port']);
  });
});

describe('transport policy (common-1660)', () => {
  beforeEach(() => {
    transportPolicy.$testReset();
  });

  afterEach(() => {
    transportPolicy.$testReset();
  });

  /** Loads a config of `environment` with `values`. */
  const load = (environment: string, values: Record<string, string> = {}): void => {
    config.load({ sources: [testTool.source({ DEPLOY_ENV: environment, ...values })] });
  };

  test('[scanner-t114] clamd off loopback is refused in production before any byte is sent; on loopback it goes', async () => {
    load('production');
    const remote = ScannerClamav.create('remote')
      .configure({ host: 'clamd.corp.example' })
      .attach();
    const error = await testTool.rejectionOf(remote.connect());
    assert.ok(error instanceof DeveloperError);
    assert.equal(error.code, 'leyyo.core.transport.refused');
    testMatch.like(error.params, {
      kind: 'clamav',
      name: 'remote',
      address: 'clamd.corp.example:3310',
      tls: 'none',
      hasCredentials: false,
    });
    const local = await opened();
    await local.close();
    testMatch.same(transportPolicy.exceptions(), []);
  });

  test('[scanner-t115] an exception from the options or SCANNER_CLAMAV_INSECURE_REASON lets clamd off loopback through; a blank reason is refused in production', async () => {
    load('production', {
      SCANNER_CLAMAV_HOST: 'clamd.invalid',
      SCANNER_CLAMAV_INSECURE_REASON: 'clamd sidecar network',
    });
    const main = ScannerClamav.configure(SCANNER_CLAMAV_CONFIG).attach();
    testMatch.like(main.$leyyo.options(), { insecure: { reason: 'clamd sidecar network' } });
    // Let through by the policy, it fails on the network: the host does not exist.
    await assert.rejects(main.connect(), ScannerUnavailableError);
    testMatch.like(transportPolicy.exceptions(), [
      {
        kind: 'clamav',
        name: 'main',
        address: 'clamd.invalid:3310',
        tls: 'none',
        reason: 'clamd sidecar network',
      },
    ]);
    const blank = ScannerClamav.create('blank')
      .configure({ host: 'clamd.invalid', insecure: { reason: '' } })
      .attach();
    const error = await testTool.rejectionOf(blank.connect());
    assert.equal((error as DeveloperError).code, 'leyyo.core.transport.no-reason');
  });
});
