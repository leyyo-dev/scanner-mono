import type { HookSet } from '@leyyo/core';
import {
  ScannerBase,
  ScannerSetup,
  type EventFinding,
  type ScanFinding,
  type ScanObject,
  type ScannerErrorClass,
  type ScannerHook,
  type ScannerOptions,
  type ScannerSettings,
  type ScanSource,
} from '@leyyo/scanner';

/**
 * The EICAR anti-virus test file (eicar.org): harmless text that every scanner reports as a
 * virus, for tests of code that scans. Built from two parts so that this source file is not
 * reported itself.
 */
export const EICAR = [
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$',
  'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*',
].join('');

/** The threat `ScannerMemory` reports for the EICAR test string, as clamd names it. */
export const EICAR_THREAT = 'Eicar-Test-Signature';

const SIGNATURE = Buffer.from(EICAR, 'latin1');

/** The `type` of the verdict events `ScannerMemory` reads (`ScannerMemoryEvent`). */
export const SCANNER_MEMORY_EVENT = 'leyyo.scanner.memory.verdict';

/**
 * A verdict event of the memory scanner, standing in for the events of a scanning service in tests
 * of code that receives them (`scanners.receive`): `{ type: SCANNER_MEMORY_EVENT, bucket, key,
 * verdict: 'infected', threats: ['Eicar-Test-Signature'] }`, or `failure` instead of `verdict` for a
 * scan that ended without one. As an object or as its JSON. An event without `bucket` or `key`, or
 * with neither a known `verdict` nor a `failure`, is malformed (`leyyo.scanner.invalid-event`).
 */
export interface ScannerMemoryEvent {
  readonly type: typeof SCANNER_MEMORY_EVENT;
  readonly bucket: string;
  readonly key: string;
  readonly version?: string | undefined;
  readonly verdict?: 'clean' | 'infected' | undefined;
  readonly threats?: readonly string[] | undefined;
  readonly failure?: string | undefined;
}

/** What a memory scanner counted: the `native` of `ScannerMemory`. */
export interface ScannerMemoryStats {
  /** How many scans it ran. */
  scans: number;
}

/** The setup of `ScannerMemory`: `.configure({})`, `.attach()`. */
export class ScannerMemorySetup extends ScannerSetup<ScannerMemory, ScannerOptions> {}

/**
 * A scanner in memory, for tests of code that scans (`prv.6.8`):
 * `ScannerMemory.create().configure({}).attach()`. It knows one virus, the EICAR test string
 * (`EICAR`): content that holds it anywhere, also across the chunks of a stream, is `infected` with
 * the threat `Eicar-Test-Signature`; anything else is `clean`. It has no config: `.configure(...)`
 * takes only options (`dsr.6.1`).
 *
 * It also stands in for a scanning service (`scanObject`): `putObject` stores an object (scanned at
 * once, or `pending` until `finishObject`); an object it was never given is `pending`, as a service
 * has no verdict for an object it has not seen. It reads verdict events of its own shape too
 * (`ScannerMemoryEvent`), so the pool's `receive` can be tested without a cloud.
 */
export class ScannerMemory extends ScannerBase<ScannerMemoryStats> {
  /**
   * Opens at start by default (the leyyo `dsr.3.8` rule): it opens nothing real, so its `native`
   * reads right after the start; `eager: false` still leaves it for its first scan.
   */
  static override defaultEager = true;

  private readonly _stats: ScannerMemoryStats = { scans: 0 };
  /** The stored objects by `bucket`, `key` and `version`, and whether their scan has ended. */
  private readonly _objects = new Map<string, { content: Uint8Array; isPending: boolean }>();

  /** The setup of a memory scanner. */
  static create(name?: string): ScannerMemorySetup {
    return new ScannerMemorySetup(
      name,
      (settings, n, _library, hooks) => new ScannerMemory(n, settings, hooks),
      undefined,
    );
  }

  protected constructor(
    name: string,
    settings: ScannerSettings<ScannerOptions, ScannerOptions>,
    hooks: HookSet<ScannerHook> | undefined,
  ) {
    super('memory', name, settings, undefined, hooks);
  }

  protected open(): Promise<ScannerMemoryStats> {
    return Promise.resolve(this._stats);
  }

  protected shut(): Promise<void> {
    return Promise.resolve();
  }

  protected check(): Promise<void> {
    return Promise.resolve();
  }

  protected override async inspect(
    native: ScannerMemoryStats,
    source: ScanSource,
  ): Promise<ScanFinding> {
    native.scans++;
    const isInfected =
      source instanceof Uint8Array ? this._holds(source) : await this._streamHolds(source);
    return isInfected
      ? { verdict: 'infected', threats: [EICAR_THREAT] }
      : { verdict: 'clean', threats: [] };
  }

  /**
   * Stores an object, as a storage that a scanning service watches would hold it: its verdict is
   * read from the content at once, or `pending` until `finishObject` with `isPending`.
   */
  putObject(object: ScanObject, content: Uint8Array, options: { isPending?: boolean } = {}): void {
    this._objects.set(this._keyOf(object), {
      content,
      isPending: options.isPending === true,
    });
  }

  /** Ends the scan of a stored object that was put with `isPending`. */
  finishObject(object: ScanObject): void {
    const stored = this._objects.get(this._keyOf(object));
    if (stored !== undefined) {
      stored.isPending = false;
    }
  }

  protected override inspectObject(
    native: ScannerMemoryStats,
    object: ScanObject,
  ): Promise<ScanFinding> {
    native.scans++;
    const stored = this._objects.get(this._keyOf(object));
    if (stored === undefined || stored.isPending) {
      return Promise.resolve({ verdict: 'pending', threats: [] });
    }
    return Promise.resolve(
      this._holds(stored.content)
        ? { verdict: 'infected', threats: [EICAR_THREAT] }
        : { verdict: 'clean', threats: [] },
    );
  }

  protected override readEvent(event: object): EventFinding | undefined {
    const e = event as Partial<Record<keyof ScannerMemoryEvent, unknown>>;
    if (e.type !== SCANNER_MEMORY_EVENT) {
      return undefined;
    }
    if (typeof e.bucket !== 'string' || typeof e.key !== 'string') {
      return { invalid: typeof e.bucket === 'string' ? 'key' : 'bucket' };
    }
    const object: ScanObject = {
      bucket: e.bucket,
      key: e.key,
      ...(typeof e.version === 'string' ? { version: e.version } : {}),
    };
    if (typeof e.failure === 'string') {
      return { object, failure: e.failure };
    }
    if (e.verdict !== 'clean' && e.verdict !== 'infected') {
      return { invalid: 'verdict' };
    }
    const threats = Array.isArray(e.threats)
      ? e.threats.filter((t): t is string => typeof t === 'string')
      : [];
    return { object, finding: { verdict: e.verdict, threats } };
  }

  protected errorClassOf(): ScannerErrorClass | undefined {
    return undefined;
  }

  /** The key of an object in the store. */
  private _keyOf(object: ScanObject): string {
    return JSON.stringify([object.bucket, object.key, object.version ?? null]);
  }

  /** Whether the bytes hold the EICAR test string. */
  private _holds(bytes: Uint8Array): boolean {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).includes(SIGNATURE);
  }

  /**
   * Whether a stream holds the EICAR test string; keeps the end of each chunk, so a string split
   * between two chunks is found too. Reads the stream to its end.
   */
  private async _streamHolds(source: AsyncIterable<Uint8Array>): Promise<boolean> {
    let tail = new Uint8Array(0);
    let isFound = false;
    for await (const chunk of source) {
      if (isFound) {
        continue;
      }
      const window = Buffer.concat([tail, chunk]);
      isFound = window.includes(SIGNATURE);
      tail = window.subarray(Math.max(0, window.length - SIGNATURE.length + 1));
    }
    return isFound;
  }
}
