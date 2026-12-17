import {
  DataSourcePoolImpl,
  DeveloperError,
  type DataSourceClass,
  type DataSourcePool,
  type DataSourcePoolSpec,
} from '@leyyo/core';
import type { ScannerBase } from './base.ts';
import { scannerHooks, type ScannerHook } from './hooks.ts';
import { scannerEventTool } from './event.ts';
import type {
  ObjectVerdict,
  ScanObject,
  ScanObjectOptions,
  ScanResult,
  ScanSource,
} from './types.ts';

/** A listener of `scanners.onVerdict`: gets every verdict `scanners.receive` read. */
export type ScannerVerdictListener = (verdict: ObjectVerdict) => void | Promise<void>;

/**
 * A class of scanner connections, abstract ones included. Only its prototype and name are needed,
 * so classes with a protected constructor (every driver) fit too.
 */
export type ScannerBaseClass<D extends ScannerBase> = DataSourceClass<D>;

/**
 * The scanner connections of the process, by name (the pool of `@leyyo/core`): `get(name?)` and
 * `get(Class, name?)` throw `leyyo.scanner.not-found` and `leyyo.scanner.wrong-class`;
 * `hook(...)` takes a `ScannerHook` or a transport of `scanner.opened` and `scanner.closed`. A read
 * attaches the setups left without `.attach()` first. `$testReset()` forgets the verdict
 * listeners too.
 */
export interface ScannerPool extends DataSourcePool<ScannerBase, ScannerHook> {
  /**
   * Scans the content with every attached connection that scans content (`canScan`) at once and
   * merges their results: `infected`
   * when any of them found a threat, the threats of all of them once each, and the names of the
   * connections in `engines`, in the order they were attached. It fails closed: when one of them
   * fails, the scan fails with its error, never `clean`. A stream is read once, so it goes to one
   * connection only.
   * @throws {DeveloperError} `leyyo.scanner.none-attached` without a connection,
   * `leyyo.scanner.none-for-content` when none of them scans content, `leyyo.scanner.stream-to-many` for a stream with more than one connection, and the errors of
   * `ScannerBase.scan`.
   */
  scan(source: ScanSource): Promise<ScanResult>;
  /**
   * The verdict of a stored object from every attached connection that gives one
   * (`canScanObject`), at once, merged: `infected` when any of them found a threat, else `pending`
   * when any of them has no verdict yet, else `clean`. It fails closed like `scan`.
   * @throws {DeveloperError} `leyyo.scanner.none-attached` without a connection,
   * `leyyo.scanner.none-for-objects` when none of them scans objects, and the errors of
   * `ScannerBase.scanObject`.
   */
  scanObject(object: ScanObject, options?: ScanObjectOptions): Promise<ScanResult>;
  /**
   * Reads one event of a scanning service, as the application's transport received it (an
   * EventBridge event from SQS, an Event Grid event from an HTTP route; an object or a JSON
   * string): asks the connections that read events (`canReadEvents`), in the order they were
   * attached, and the first that knows it gives the verdict (`ScannerBase.verdictOf`). Then it
   * awaits every listener of `onVerdict`, one after the other in the order they were added, and
   * answers the verdict; `undefined` (and no listener called) when no connection knows the event.
   * A listener that fails makes it reject with that error, so the transport delivers the event
   * again; the listeners before it ran, and run again then. Leyyo has no transport and keeps no
   * verdict: the application consumes the queue or serves the route and calls `receive`.
   * @throws {DeveloperError} `leyyo.scanner.none-attached`, `leyyo.scanner.none-for-events` when no
   * connection reads events, and the errors of `ScannerBase.verdictOf`.
   */
  receive(event: unknown): Promise<ObjectVerdict | undefined>;
  /**
   * Adds a listener of the verdicts `receive` reads: `clean` or `infected` with the threat names,
   * or the `error` of a scan without a verdict. Gives the function that removes it.
   */
  onVerdict(listener: ScannerVerdictListener): () => void;
}

/** The spec of the pool: its hooks and the errors with the area's keys. */
const SPEC: DataSourcePoolSpec<ScannerBase, ScannerHook> = {
  hooks: scannerHooks,
  resetKey: 'leyyo.scanner.scanners',
  errors: {
    notFound: (name) =>
      new DeveloperError('leyyo.scanner.not-found', 'No scanner connection of this name', {
        name,
        hint: 'Only the connections the application attached (or set up and built at start) are in the pool.',
        fix: `Set it up in the application: ScannerClamav.named('${name}').configure({ ... }), or ask for a name it has.`,
      }),
    wrongClass: (name, expected, found) =>
      new DeveloperError(
        'leyyo.scanner.wrong-class',
        'The scanner connection of this name is of another class',
        {
          name,
          expected,
          actual: found.constructor.name,
          hint: 'The pool holds one connection per name; the class asked for must be its driver class or a parent of it.',
          fix: `Ask for scanners.get(${found.constructor.name}, '${name}'), or attach a ${expected} under another name.`,
        },
      ),
    duplicateName: (connection) =>
      new DeveloperError(
        'leyyo.scanner.duplicate-name',
        'A scanner connection of this name is already attached',
        {
          name: connection.name,
          hint: 'Names are unique in the pool; a second connection of one name would hide the first.',
          fix: "Give each connection its own name: ScannerClamav.named('uploads').configure({ ... }), or attach the setup once.",
        },
      ),
  },
};

/** The pool with the scans and verdicts of the area; not exported from the package. */
class ScannerPoolImpl extends DataSourcePoolImpl<ScannerBase, ScannerHook> implements ScannerPool {
  private readonly _listeners = new Set<ScannerVerdictListener>();

  /** Takes the spec of the area's pool. */
  constructor() {
    super(SPEC);
  }

  async scan(source: ScanSource): Promise<ScanResult> {
    const list = this._able('content', (c) => c.canScan);
    if (!(source instanceof Uint8Array) && list.length > 1) {
      throw new DeveloperError(
        'leyyo.scanner.stream-to-many',
        'A stream is read once, so it cannot go to several scanners',
        {
          connections: list.map((c) => c.name).join(', '),
          hint: 'scanners.scan sends the content to every attached scanner; a stream can be read by one of them only.',
          fix: "Read the content into a Buffer first (await buffer(stream) of node:stream/consumers), or scan the stream with one connection: scanners.get('main').scan(stream).",
        },
      );
    }
    return this._merge(await Promise.all(list.map((c) => c.scan(source))));
  }

  async scanObject(object: ScanObject, options?: ScanObjectOptions): Promise<ScanResult> {
    const list = this._able('objects', (c) => c.canScanObject);
    return this._merge(await Promise.all(list.map((c) => c.scanObject(object, options))));
  }

  async receive(event: unknown): Promise<ObjectVerdict | undefined> {
    const list = this._readers();
    // Parsed once for every connection that is asked.
    const given = scannerEventTool.parse(event);
    let verdict: ObjectVerdict | undefined;
    for (const connection of list) {
      verdict = connection.verdictOf(given);
      if (verdict !== undefined) {
        break;
      }
    }
    if (verdict === undefined) {
      return undefined;
    }
    for (const listener of [...this._listeners]) {
      await listener(verdict);
    }
    return verdict;
  }

  onVerdict(listener: ScannerVerdictListener): () => void {
    // A wrapper of its own, so the same function added twice runs twice and is removed once.
    const own: ScannerVerdictListener = (v) => listener(v);
    this._listeners.add(own);
    return () => {
      this._listeners.delete(own);
    };
  }

  override $testReset(): void {
    super.$testReset();
    this._listeners.clear();
  }

  /**
   * The connections that support an operation, in the order they were attached.
   * @throws {DeveloperError} `leyyo.scanner.none-attached`, `leyyo.scanner.none-for-content`,
   * `leyyo.scanner.none-for-objects`.
   */
  private _able(what: 'content' | 'objects', isAble: (c: ScannerBase) => boolean): ScannerBase[] {
    const all = this._attached();
    const able = all.filter(isAble);
    if (able.length > 0) {
      return able;
    }
    const connections = this._names(all);
    if (what === 'content') {
      throw new DeveloperError(
        'leyyo.scanner.none-for-content',
        'No attached scanner connection scans content',
        {
          connections,
          hint: 'The attached scanners only give the verdicts of stored objects (scanObject); none takes content.',
          fix: 'Attach a scanner that scans content (ScannerClamav), or call scanners.scanObject with the object.',
        },
      );
    }
    throw new DeveloperError(
      'leyyo.scanner.none-for-objects',
      'No attached scanner connection scans objects',
      {
        connections,
        hint: 'The attached scanners only scan content (scan); none gives the verdict of a stored object.',
        fix: 'Attach a scanner of a scanning service (a cloud driver), or read the object and call scanners.scan with its content.',
      },
    );
  }

  /**
   * The connections that read events, in the order they were attached.
   * @throws {DeveloperError} `leyyo.scanner.none-attached`, `leyyo.scanner.none-for-events`.
   */
  private _readers(): ScannerBase[] {
    const all = this._attached();
    const able = all.filter((c) => c.canReadEvents);
    if (able.length === 0) {
      throw new DeveloperError(
        'leyyo.scanner.none-for-events',
        'No attached scanner connection reads the events of a scanning service',
        {
          connections: this._names(all),
          hint: 'scanners.receive asks the connections of scanning services that send their verdicts as events (the AWS and Azure drivers); none is attached.',
          fix: 'Attach the driver of the service that sends the events: ScannerAws.configure(SCANNER_AWS_CONFIG) for GuardDuty, ScannerAzure.configure(SCANNER_AZURE_CONFIG) for Defender.',
        },
      );
    }
    return able;
  }

  /**
   * Every connection, at least one.
   * @throws {DeveloperError} `leyyo.scanner.none-attached`.
   */
  private _attached(): ScannerBase[] {
    const all = this.list();
    if (all.length === 0) {
      throw new DeveloperError('leyyo.scanner.none-attached', 'No scanner connection is attached', {
        hint: 'scanners.scan, scanners.scanObject and scanners.receive ask the attached scanners; without one nothing would be scanned, and nothing is ever taken as clean.',
        fix: 'Set up a scanner in the application: ScannerClamav.configure(SCANNER_CLAMAV_CONFIG); in tests, ScannerMemory.create().configure({}) of @leyyo/scanner/testing.',
      });
    }
    return all;
  }

  /** The connections for a message: `name (tech)`, joined. */
  private _names(all: readonly ScannerBase[]): string {
    return all.map((c) => `${c.name} (${c.tech})`).join(', ');
  }

  /** One result of several: `infected` over `pending` over `clean`, threats and engines of all. */
  private _merge(results: readonly ScanResult[]): ScanResult {
    const verdicts = new Set(results.map((r) => r.verdict));
    return {
      verdict: verdicts.has('infected')
        ? 'infected'
        : verdicts.has('pending')
          ? 'pending'
          : 'clean',
      threats: [...new Set(results.flatMap((r) => r.threats))],
      engines: results.flatMap((r) => r.engines),
    };
  }
}

/** The scanner connections of the process: `scanners.get('uploads')`, `scanners.scan(bytes)`. */
export const scanners: ScannerPool = new ScannerPoolImpl();
