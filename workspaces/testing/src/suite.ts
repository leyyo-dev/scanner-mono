import { strict as assert } from 'node:assert';
import { afterAll, beforeAll, describe, test } from 'vitest';
import type { ScanObject, ScannerBase } from '@leyyo/scanner';
import { EICAR } from '@leyyo/scanner/testing';

/** What `scannerSuite` tests: a driver, through a connection it attaches. */
export interface ScannerSuiteTarget {
  /** Creates an attached, unopened connection of the driver under `name`. */
  readonly attach: (name: string) => ScannerBase;
  /** How long one test may take, in milliseconds; Vitest's default when missing. */
  readonly timeoutMs?: number;
  /** Whether the driver scans content (`scan`); `true` by default. */
  readonly content?: boolean;
  /**
   * For a driver of a scanning service (`scanObject`): how the suite stores an object where the
   * service watches it, and how long it waits for the verdict. Without it the object tests are
   * skipped.
   */
  readonly objects?: {
    /** Stores the content as the object, where the scanner watches it. */
    readonly put: (object: ScanObject, content: Uint8Array) => Promise<void>;
    /** The bucket or container the suite writes to. */
    readonly bucket: string;
    /** How long `scanObject` waits for a verdict, in milliseconds; 0 by default. */
    readonly waitMs?: number;
  };
}

/** The bytes of a text. */
const bytesOf = (text: string): Uint8Array => new TextEncoder().encode(text);

/**
 * The bytes as a stream of chunks of `size` bytes.
 * @yields {Uint8Array} one chunk at a time.
 */
async function* chunksOf(bytes: Uint8Array, size: number): AsyncGenerator<Uint8Array> {
  for (let start = 0; start < bytes.length; start += size) {
    await Promise.resolve();
    yield bytes.subarray(start, start + size);
  }
}

/**
 * The behaviour every scanner driver must have: `scannerSuite({ attach })`. The suite opens the
 * connection, scans clean content and the EICAR test string (bytes and streams) and closes it at
 * the end. A server suite runs it only when the driver's keys are set (`dsr.7.1`).
 */
export function scannerSuite(target: ScannerSuiteTarget): void {
  let scanner: ScannerBase;
  const name = `suite-${String(process.pid)}`;
  const timeoutMs = target.timeoutMs;

  beforeAll(async () => {
    scanner = target.attach(name);
    await scanner.connect();
  }, timeoutMs);

  afterAll(async () => {
    await scanner.close();
  });

  describe('scanner driver: connection', () => {
    test(
      '[scanner-t1] the scanner answers a ping',
      async () => {
        await scanner.ping();
        assert.equal(scanner.isConnected, true);
      },
      timeoutMs,
    );
  });

  const objects = target.objects;
  describe.runIf(objects !== undefined)('scanner driver: stored objects', () => {
    const key = (name: string): string => `leyyo-scanner-suite/${String(process.pid)}/${name}`;
    const waitMs = objects?.waitMs ?? 0;

    test(
      '[scanner-t44] a clean stored object is clean, by the connection',
      async () => {
        const object = { bucket: objects?.bucket ?? '', key: key('clean.txt') };
        await objects?.put(object, bytesOf('Hello, this is a plain text file.\n'));
        const result = await scanner.scanObject(object, { waitMs });
        assert.deepEqual(result, { verdict: 'clean', threats: [], engines: [name] });
      },
      timeoutMs,
    );

    test(
      '[scanner-t45] a stored EICAR test file is infected (a service may give no threat names)',
      async () => {
        const object = { bucket: objects?.bucket ?? '', key: key('eicar.txt') };
        await objects?.put(object, bytesOf(EICAR));
        const result = await scanner.scanObject(object, { waitMs });
        assert.equal(result.verdict, 'infected');
        assert.ok(result.threats.every((t) => t.length > 0));
        assert.deepEqual(result.engines, [name]);
      },
      timeoutMs,
    );
  });

  describe.runIf(target.content !== false)('scanner driver', () => {
    test(
      '[scanner-t2] clean bytes are clean, scanned by the connection',
      async () => {
        const result = await scanner.scan(bytesOf('Hello, this is a plain text file.\n'));
        assert.deepEqual(result, { verdict: 'clean', threats: [], engines: [name] });
      },
      timeoutMs,
    );

    test(
      '[scanner-t3] empty content is clean',
      async () => {
        const result = await scanner.scan(new Uint8Array(0));
        assert.equal(result.verdict, 'clean');
      },
      timeoutMs,
    );

    test(
      '[scanner-t4] the EICAR test string is infected, with the name of the threat',
      async () => {
        const result = await scanner.scan(bytesOf(EICAR));
        assert.equal(result.verdict, 'infected');
        assert.ok(result.threats.length > 0);
        assert.ok(result.threats.every((t) => t.length > 0));
        assert.deepEqual(result.engines, [name]);
      },
      timeoutMs,
    );

    test(
      '[scanner-t5] a stream is read to its end: the EICAR test string split over its chunks is infected',
      async () => {
        const result = await scanner.scan(chunksOf(bytesOf(EICAR), 7));
        assert.equal(result.verdict, 'infected');
      },
      timeoutMs,
    );

    test(
      '[scanner-t6] a clean stream larger than one chunk is clean',
      async () => {
        const big = new Uint8Array(300_000).fill(0x61);
        const result = await scanner.scan(chunksOf(big, 50_000));
        assert.equal(result.verdict, 'clean');
      },
      timeoutMs,
    );
  });
}
