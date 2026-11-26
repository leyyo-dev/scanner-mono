import type { HookSet } from '@leyyo/core';
import {
  ScannerBase,
  ScannerSetup,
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
 * has no verdict for an object it has not seen.
 */
export class ScannerMemory extends ScannerBase<ScannerMemoryStats> {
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
