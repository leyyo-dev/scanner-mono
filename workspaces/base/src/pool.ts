import { DeveloperError, type HookTransport, type HookAddOptions, testResets } from '@leyyo/core';
import { SCANNER_DEFAULT_NAME, type ScannerBase } from './base.ts';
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
export interface ScannerBaseClass<D extends ScannerBase> {
  /** The prototype every connection of the class has. */
  readonly prototype: D;
  /** The class name, for messages. */
  readonly name: string;
}

/** The scanner connections of the process, by name. */
export interface ScannerPool {
  /**
   * The connection of the name (`main` when none is given).
   * @throws {DeveloperError} `leyyo.scanner.not-found` when there is none.
   */
  get(name?: string): ScannerBase;
  /**
   * The connection of the name, typed by its class (`main` when no name is given).
   * @throws {DeveloperError} `leyyo.scanner.not-found` when there is none,
   * `leyyo.scanner.wrong-class` when it is of another class.
   */
  get<D extends ScannerBase>(cls: ScannerBaseClass<D>, name?: string): D;
  /** The connection of the name, or `undefined`. */
  find(name?: string): ScannerBase | undefined;
  /** Every connection, in the order they were attached. */
  list(): ScannerBase[];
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
  /**
   * Attaches a hook (`docs/hooks.md` of leyyo/common-mono): a `ScannerHook`, or a transport whose
   * `send` takes `scanner.opened` and `scanner.closed`. Every hook gets every event; secrets of
   * the driver's config go out as digests made with `options.digestKey`, else they are left out.
   * It reaches every connection without hooks of its own (`.hook(...)` of its setup); with
   * `options.override` also those, and their own hooks are skipped then. Only the application
   * attaches.
   * @throws {DeveloperError} `leyyo.core.pool.attach-in-construction`,
   * `leyyo.core.pool.attach-from-package`.
   */
  hook(hook: ScannerHook | HookTransport, options?: HookAddOptions): void;
  /** Only for tests: forgets every connection, setup, hook and verdict listener without closing them. */
  $testReset(): void;
  /**
   * Members only leyyo packages use.
   * @internal
   */
  readonly $leyyo: ScannerPoolLeyyo;
}

/**
 * The members of `ScannerPool` only leyyo packages use: its `$leyyo` view.
 * @internal
 */
interface ScannerPoolLeyyo {
  /** Remembers a setup until it is attached. */
  track(setup: object): void;

  /** Forgets a setup that was built outside the pool (`ScannerSetup.$leyyo.build()`). */
  untrack(setup: object): void;

  /**
   * Adds an attached connection.
   * @throws {DeveloperError} `leyyo.scanner.duplicate-name`.
   */
  add(setup: object, connection: ScannerBase): void;

  /**
   * Attaches every setup left without `.attach()`, in the order they were created; the host calls
   * it before it opens the connections.
   */
  verify(): void;
}

/** The pool with the methods the package uses itself; not exported from the package. */
class ScannerPoolImpl implements ScannerPool {
  private _view: ScannerPoolLeyyo | undefined;
  private readonly _connections = new Map<string, ScannerBase>();
  private readonly _pending = new Set<object>();
  private readonly _listeners = new Set<ScannerVerdictListener>();

  /**
   * Members only leyyo packages use.
   * @internal
   */
  get $leyyo(): ScannerPoolLeyyo {
    this._view ??= {
      track: (setup) => {
        this._pending.add(setup);
      },
      untrack: (setup) => {
        this._pending.delete(setup);
      },
      add: (setup, connection) => {
        this._add(setup, connection);
      },
      verify: () => {
        this._verify();
      },
    };
    return this._view;
  }

  /** The connection of the name. */
  get(name?: string): ScannerBase;
  /** The connection of the name, typed by its class. */
  get<D extends ScannerBase>(cls: ScannerBaseClass<D>, name?: string): D;
  get<D extends ScannerBase>(
    clsOrName?: string | ScannerBaseClass<D>,
    name?: string,
  ): ScannerBase | D {
    const cls = typeof clsOrName === 'string' ? undefined : clsOrName;
    const given = (typeof clsOrName === 'string' ? clsOrName : name) ?? SCANNER_DEFAULT_NAME;
    const found = this._connections.get(given);
    if (found === undefined) {
      throw new DeveloperError('leyyo.scanner.not-found', 'No scanner connection of this name', {
        name: given,
        hint: 'Only the connections the application attached (or set up and built at start) are in the pool.',
        fix: `Set it up in the application: ScannerClamav.named('${given}').configure({ ... }), or ask for a name it has.`,
      });
    }
    if (cls !== undefined && !Object.prototype.isPrototypeOf.call(cls.prototype, found)) {
      throw new DeveloperError(
        'leyyo.scanner.wrong-class',
        'The scanner connection of this name is of another class',
        {
          name: given,
          expected: cls.name,
          actual: found.constructor.name,
          hint: 'The pool holds one connection per name; the class asked for must be its driver class or a parent of it.',
          fix: `Ask for scanners.get(${found.constructor.name}, '${given}'), or attach a ${cls.name} under another name.`,
        },
      );
    }
    return found;
  }

  find(name = SCANNER_DEFAULT_NAME): ScannerBase | undefined {
    return this._connections.get(name);
  }

  list(): ScannerBase[] {
    return [...this._connections.values()];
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

  hook(hook: ScannerHook | HookTransport, options?: HookAddOptions): void {
    scannerHooks.add(hook, options);
  }

  $testReset(): void {
    this._connections.clear();
    this._pending.clear();
    this._listeners.clear();
    scannerHooks.$testReset();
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

  /**
   * Adds an attached connection.
   * @throws {DeveloperError} `leyyo.scanner.duplicate-name`.
   */
  private _add(setup: object, connection: ScannerBase): void {
    this._pending.delete(setup);
    if (this._connections.has(connection.name)) {
      throw new DeveloperError(
        'leyyo.scanner.duplicate-name',
        'A scanner connection of this name is already attached',
        {
          name: connection.name,
          hint: 'Names are unique in the pool; a second connection of one name would hide the first.',
          fix: "Give each connection its own name: ScannerClamav.named('uploads').configure({ ... }), or attach the setup once.",
        },
      );
    }
    this._connections.set(connection.name, connection);
  }

  /**
   * Attaches every setup left without `.attach()`, in the order they were created; the host calls
   * it before it opens the connections.
   */
  private _verify(): void {
    for (const setup of [...this._pending]) {
      (setup as { attach(): unknown }).attach();
    }
  }
}

/** The scanner connections of the process: `scanners.get('uploads')`, `scanners.scan(bytes)`. */
export const scanners: ScannerPool = new ScannerPoolImpl();

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.scanner.scanners', () => {
  scanners.$testReset();
});
