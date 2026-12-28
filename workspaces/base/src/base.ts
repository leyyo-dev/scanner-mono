import {
  BaseError,
  config,
  connections,
  DeveloperError,
  logger,
  networkErrors,
  sourceHookTool,
  sourceSettings,
  type ConnectionDirection,
  type HookSet,
  type SourceSettings,
} from '@leyyo/core';
import { setTimeout as sleep } from 'node:timers/promises';
import { ScannerConfig } from './config/scanner.config.ts';
import { scannerHooks, type ScannerHook } from './hooks.ts';
import { scannerMetrics } from './metrics.ts';
import { ScanTooLargeError } from './scan-too-large.error.ts';
import { ScannerQuotaError } from './scanner-quota.error.ts';
import { ScannerSystemError } from './scanner-system.error.ts';
import { ScannerTimeoutError } from './scanner-timeout.error.ts';
import { ScannerUnavailableError } from './scanner-unavailable.error.ts';
import { scannerEventTool } from './event.ts';
import type {
  EventFinding,
  ObjectVerdict,
  ScanFinding,
  ScanObject,
  ScanObjectOptions,
  ScanResult,
  ScanSource,
} from './types.ts';
import { FQN } from './leyyo/namespace.ts';

const log = logger.named(FQN.of('ScannerBase'));

/** One of the error classes of the package. */
export type ScannerErrorClass =
  | typeof ScannerUnavailableError
  | typeof ScannerTimeoutError
  | typeof ScannerQuotaError
  | typeof ScanTooLargeError
  | typeof ScannerSystemError;

/** The error classes of the package: the answers of a scanner, or its absence. */
const OWN_CLASSES: readonly ScannerErrorClass[] = [
  ScannerUnavailableError,
  ScannerTimeoutError,
  ScannerQuotaError,
  ScanTooLargeError,
  ScannerSystemError,
];

/** The name of a scanner connection created without one. */
export const SCANNER_DEFAULT_NAME = 'main';

/**
 * The options every driver shares; a driver's options extend them. The timeout has a default of
 * the driver (its README gives it): a generous ceiling meant only to stop waiting forever on a
 * scanner that went silent, not to bound the length of a scan. `0` turns it off.
 */
export interface ScannerOptions {
  /** How long the scanner may stay silent in a scan or a ping; the driver's default when missing. */
  readonly timeoutMs?: number | undefined;
  /**
   * Whether the connection opens at start. Off by default (on for the memory scanner): a scanner
   * connection opens on its first scan, so its driver loads its library and connects only then,
   * and a scanner that is down or a wrong secret shows there. Its config is still read and checked
   * at start. `SCANNER_EAGER` wins over it.
   */
  readonly eager?: boolean | undefined;
}

/**
 * Where a connection takes its settings from, given by its setup: the options themselves, or the
 * config section to read them from at bootstrap (`SourceSettings` of `@leyyo/core`).
 */
export type ScannerSettings<O extends object, C extends object> = SourceSettings<O, C>;

/**
 * What only the packages of leyyo use of a connection (`nam.1.6`).
 * @internal
 */
export interface ScannerBaseLeyyo<O> {
  /** The options of the connection, read from its config on the first call (after the load). */
  options(): O;
  /** What `.native(...)` gave the driver; `undefined` without it. */
  readonly library: unknown;
  /**
   * Whether the connection opens at start: `SCANNER_EAGER`, else its own `eager`, else the default
   * of its driver (`defaultEager`). Reads its options (after the config load).
   */
  isEager(): boolean;
}

/** The public method of each operation, for the messages of `leyyo.scanner.unsupported`. */
const METHODS = { scan: 'scan', 'scan-object': 'scanObject', event: 'verdictOf' } as const;

/** How long `scanObject` waits between two looks by default. */
const POLL_MS = 1000;

/** The caller's stream failed while a driver read it; its error goes back as it is. */
interface SourceFailure {
  isFailed: boolean;
  error: unknown;
}

const NAME = /^[a-z][a-z0-9]*(-[a-z0-9]+)*$/;

/**
 * A named connection to a virus scanner (a clamd server, a scanning service). Drivers extend it
 * with how they talk to their scanner (`open`, `shut`, `check`, `inspect`, `errorClassOf`); the
 * base gives every driver the same setup, lifecycle, health check, metrics, error mapping and the
 * public operations: `scan` (the content, `inspect`) and `scanObject` (an object a scanning service
 * watches, `inspectObject`). A driver implements one of them or both (`canScan`, `canScanObject`).
 * The lifecycle reads its config at bootstrap and opens it there when it is eager; any other
 * connection opens on its first scan. It closes at shutdown.
 *
 * It fails closed: a scan that cannot end with a verdict of the scanner throws, it never answers
 * `clean`.
 */
export abstract class ScannerBase<
  N = unknown,
  O extends ScannerOptions = ScannerOptions,
  C extends object = O,
> {
  /**
   * The setup of the connection `main`, configured: `{Driver}.configure({ ... })`. The steps after
   * it (`.native(...)`, `.hook(...)`, `.optional()`) chain; `.attach()` is optional: it builds the
   * connection there and returns it, else the connection is built when the application starts.
   */
  static configure<S extends { configure(value: never): S }>(
    this: { create(name?: string): S },
    value: Parameters<S['configure']>[0],
  ): S {
    return this.create().configure(value);
  }

  /** The setup of a connection with a name, configured next: `{Driver}.named('uploads').configure({ ... })`. */
  static named<S extends { configure(value: never): S }>(
    this: { create(name?: string): S },
    name: string,
  ): Pick<S, 'configure'> {
    const setup = this.create(name);
    return { configure: (value) => setup.configure(value) };
  }

  /**
   * What the driver does with its scanner: `outbound` (it only sends the application's scans;
   * nothing inbound is mounted on it), so a connection opens on its first scan unless it is eager.
   * Read by `ScannerHost` for its connection (`connections.start` of `@leyyo/core`) and by the
   * manifest (broker-308).
   */
  static direction: ConnectionDirection = 'outbound';

  /**
   * Whether a connection of the driver opens at start when neither its own `eager` (option or key)
   * nor `SCANNER_EAGER` says: off, so it opens on its first scan. The memory scanner says `true`:
   * it opens nothing real, so its `native` reads right after the start.
   */
  static defaultEager = false;

  /** The name of the connection, unique among the scanner connections of the process. */
  readonly name: string;
  /** The driver, e.g. `clamav`. */
  readonly tech: string;
  private readonly _scannerSettings: ScannerSettings<O, C>;
  private readonly _scannerLibrary: unknown;
  /** The connection's own hooks, from `.hook(...)` of its setup. */
  private readonly _scannerHooks: HookSet<ScannerHook> | undefined;
  private _scannerResolved: O | undefined;
  private _scannerLeyyo: ScannerBaseLeyyo<O> | undefined;
  private _native: N | undefined;
  /** The connect on its way: a second `connect` joins it, `close` waits for it. */
  private _scannerConnecting: Promise<void> | undefined;
  /** When the connection opened, epoch milliseconds, for the `closed` hook. */
  private _scannerOpenedAt = 0;

  /**
   * Takes the driver, the name, where the settings come from, what `.native(...)` gave and the
   * hooks `.hook(...)` gave.
   * @throws {DeveloperError} `leyyo.scanner.invalid-name`.
   */
  protected constructor(
    tech: string,
    name: string | undefined,
    settings: ScannerSettings<O, C>,
    library?: unknown,
    hooks?: HookSet<ScannerHook>,
  ) {
    const given = name ?? SCANNER_DEFAULT_NAME;
    if (!NAME.test(given)) {
      throw new DeveloperError(
        'leyyo.scanner.invalid-name',
        'A scanner connection name is kebab-case',
        {
          name: given,
          hint: 'The name keys the connection in the pool, its config prefix and its metrics; it is lowercase kebab-case.',
          fix: "Give a kebab-case name: ScannerClamav.named('uploads').configure({ ... }), or leave it out for 'main'.",
        },
      );
    }
    this.tech = tech;
    this.name = given;
    this._scannerSettings = settings;
    this._scannerLibrary = library;
    this._scannerHooks = hooks;
  }

  /**
   * The view of the connection for the packages of leyyo.
   * @internal
   */
  get $leyyo(): ScannerBaseLeyyo<O> {
    this._scannerLeyyo ??= {
      options: () => this.resolved(),
      library: this._scannerLibrary,
      isEager: () =>
        this._scannerAreaEager() ??
        (this.resolved().eager ?? (this.constructor as { defaultEager?: boolean }).defaultEager) ===
          true,
    };
    return this._scannerLeyyo;
  }

  /**
   * The client of the driver, for what Leyyo does not offer.
   * @throws {DeveloperError} `leyyo.scanner.not-open` before `connect`.
   */
  get native(): N {
    if (this._native === undefined) {
      throw new DeveloperError(
        'leyyo.scanner.not-open',
        'The native client exists once the connection is open',
        {
          connection: this.name,
          driver: this.tech,
          hint: 'The client of the driver is made when the connection opens: at bootstrap when it is eager, else on its first scan, or by connect().',
          fix: 'Read native after the first scan of the connection, or await connection.connect() first; eager: true (or SCANNER_EAGER=true) opens it at bootstrap.',
        },
      );
    }
    return this._native;
  }

  /** Whether the connection is open. */
  get isConnected(): boolean {
    return this._native !== undefined;
  }

  /** What the driver does with its scanner: the `static direction` of its class. */
  get direction(): ConnectionDirection {
    return (this.constructor as { direction?: ConnectionDirection }).direction ?? 'outbound';
  }

  /** Whether the driver scans content (`scan`): it implements `inspect`. */
  get canScan(): boolean {
    return this.inspect !== undefined;
  }

  /** Whether the driver gives the verdict of a stored object (`scanObject`): it implements `inspectObject`. */
  get canScanObject(): boolean {
    return this.inspectObject !== undefined;
  }

  /** Whether the driver reads the verdict events of its scanning service (`verdictOf`): it implements `readEvent`. */
  get canReadEvents(): boolean {
    return this.readEvent !== undefined;
  }

  /**
   * Opens the connection: `ScannerHost` calls it at bootstrap for an eager connection, else its
   * first scan does, after the config is loaded. Does nothing when it is open; a call while one
   * opens waits for that one.
   * @throws {ScannerUnavailableError} and the other error classes, mapped from the driver's error.
   * @param signal aborts the open (the deadline of a shared first open, `CONNECTIONS_OPEN_TIMEOUT_MS`
   * of `@leyyo/core`): it fails at once, so the next call opens again, and a client that opens
   * anyway is closed.
   */
  async connect(signal?: AbortSignal): Promise<void> {
    if (this._native !== undefined) {
      return;
    }
    // A missing or wrong config is the config's error, never one of the scanner.
    this.resolved();
    // One open at a time: concurrent calls share it, so the driver never opens two clients.
    const connecting = (this._scannerConnecting ??= this._scannerConnect(signal));
    try {
      await connecting;
    } finally {
      if (this._scannerConnecting === connecting) {
        this._scannerConnecting = undefined;
      }
    }
  }

  /**
   * Opens the client, or fails as soon as `signal` aborts; a client that still opens after that is
   * closed when it arrives.
   */
  private async _openWithin(signal: AbortSignal | undefined): Promise<N> {
    if (signal === undefined) {
      return this.open();
    }
    const params = { connection: this.name, driver: this.tech, op: 'connect', reason: 'aborted' };
    if (signal.aborted) {
      throw new ScannerUnavailableError(params);
    }
    const aborted = Promise.withResolvers<never>();
    const state = { isAborted: false };
    const onAbort = (): void => {
      state.isAborted = true;
      aborted.reject(new ScannerUnavailableError(params));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    const opening = (async () => this.open())();
    try {
      return await Promise.race([opening, aborted.promise]);
    } catch (e) {
      if (state.isAborted) {
        // An open that fails late opened nothing; a client that fails to close is logged.
        void opening.then(
          (late) =>
            Promise.resolve()
              .then(() => this.shut(late))
              .catch((f: unknown) => {
                log.warn('a client that opened after its open was aborted failed to close', f, {
                  connection: this.name,
                  driver: this.tech,
                });
              }),
          () => undefined,
        );
      }
      throw e;
    } finally {
      signal.removeEventListener('abort', onAbort);
    }
  }

  /** Opens the client and reports it; the work of one `connect`, however many wait for it. */
  private async _scannerConnect(signal: AbortSignal | undefined): Promise<void> {
    try {
      this._native = await this._openWithin(signal);
    } catch (e) {
      throw this.mapError(e, 'connect');
    }
    this._scannerOpenedAt = Date.now();
    sourceHookTool.opened(scannerHooks, {
      area: 'scanner',
      tech: this.tech,
      name: this.name,
      driver: this,
      settings: this._scannerSettings,
      options: this.resolved(),
      library: this._scannerLibrary,
      own: this._scannerHooks,
    });
  }

  /**
   * Closes the connection; the lifecycle calls it at shutdown. Does nothing when it is closed. A
   * connect on its way is waited for, and the client it opened is closed.
   * @throws {ScannerSystemError} and the other error classes, mapped from the driver's error.
   */
  async close(): Promise<void> {
    // A connect on its way ends first, so the client it opens is closed here, never left open.
    await this._scannerConnecting?.catch(() => undefined);
    const native = this._native;
    if (native === undefined) {
      return;
    }
    this._native = undefined;
    try {
      await this.shut(native);
    } catch (e) {
      throw this.mapError(e, 'close');
    } finally {
      sourceHookTool.closed(scannerHooks, {
        area: 'scanner',
        tech: this.tech,
        name: this.name,
        openedAt: this._scannerOpenedAt,
        own: this._scannerHooks,
      });
    }
  }

  /**
   * The health check: the driver's cheapest call that proves the scanner answers (clamd's `PING`).
   * A connection left for its first scan opens first.
   * @throws {ScannerUnavailableError} when the connection is not open, and the other error
   * classes, mapped from the driver's error.
   */
  async ping(): Promise<void> {
    const connection = connections.find('scanner', this.name);
    try {
      const native = await this.ensureNative('ping');
      try {
        await this.check(native);
      } catch (e) {
        throw this.mapError(e, 'ping');
      }
      connection?.report();
    } catch (e) {
      this._report(connection, e);
      throw e;
    }
  }

  /**
   * Scans the content: the bytes, or a stream of byte chunks read once to its end. Measured in
   * `scannerMetrics` by its verdict, or `error`. It fails closed: every failure throws, so the
   * content is never taken as clean without the scanner's verdict. An error of the caller's stream
   * comes back as it is.
   * @throws {DeveloperError} `leyyo.scanner.unsupported` for a driver that only scans objects,
   * `leyyo.scanner.invalid-source`, `leyyo.scanner.invalid-chunk`.
   * @throws {ScannerUnavailableError} when the connection is not open or the scanner cannot be
   * reached, {ScanTooLargeError}, {ScannerTimeoutError}, {ScannerQuotaError},
   * {ScannerSystemError}.
   */
  async scan(source: ScanSource): Promise<ScanResult> {
    this._assertSupported('scan', this.canScan);
    this._assertSource(source);
    const connection = connections.find('scanner', this.name);
    // A connection known to be down fails at once, without waiting for a network timeout.
    connection?.assertUp();
    const startedAt = performance.now();
    const failure: SourceFailure = { isFailed: false, error: undefined };
    try {
      const native = await this.ensureNative('scan');
      const content = source instanceof Uint8Array ? source : this._watch(source, failure);
      let finding: ScanFinding;
      try {
        if (this.inspect === undefined) {
          throw this._unsupported('scan');
        }
        finding = await this.inspect(native, content);
      } catch (e) {
        throw failure.isFailed ? failure.error : this.mapError(e, 'scan');
      }
      const result = this._resultOf(finding, 'scan');
      scannerMetrics.measured(this.name, result.verdict, (performance.now() - startedAt) / 1000);
      connection?.report();
      return result;
    } catch (e) {
      this._report(connection, e);
      scannerMetrics.measured(this.name, 'error', (performance.now() - startedAt) / 1000);
      throw e;
    }
  }

  /**
   * The verdict of an object that a scanning service watches (GuardDuty for S3, Defender for
   * Storage): the scanner scanned it, or scans it, in its own storage, so nothing is sent. While
   * the scanner has no verdict it answers `pending`; with `waitMs` it looks again every `pollMs`
   * until it has one or the time is up, then answers what it has. `pending` is never `clean`
   * (`@IsVirusFree` fails it). Measured in `scannerMetrics` like `scan`.
   * @throws {DeveloperError} `leyyo.scanner.unsupported` for a driver that only scans content,
   * `leyyo.scanner.invalid-object`, `leyyo.scanner.invalid-wait`.
   * @throws {ScannerUnavailableError} and the other error classes, mapped from the driver's error.
   */
  async scanObject(object: ScanObject, options: ScanObjectOptions = {}): Promise<ScanResult> {
    this._assertSupported('scan-object', this.canScanObject);
    this._assertObject(object);
    const waitMs = this._waitOption(options.waitMs, 'waitMs', 0);
    const pollMs = this._waitOption(options.pollMs, 'pollMs', POLL_MS);
    const connection = connections.find('scanner', this.name);
    connection?.assertUp();
    const startedAt = performance.now();
    const deadline = Date.now() + waitMs;
    try {
      const native = await this.ensureNative('scan-object');
      let result = await this._lookAt(native, object);
      while (result.verdict === 'pending' && Date.now() < deadline) {
        await sleep(Math.min(pollMs, Math.max(0, deadline - Date.now())));
        result = await this._lookAt(native, object);
      }
      scannerMetrics.measured(this.name, result.verdict, (performance.now() - startedAt) / 1000);
      connection?.report();
      return result;
    } catch (e) {
      this._report(connection, e);
      scannerMetrics.measured(this.name, 'error', (performance.now() - startedAt) / 1000);
      throw e;
    }
  }

  /**
   * The verdict of a stored object in an event of the scanning service (GuardDuty's EventBridge
   * event, Defender's Event Grid event), as the application's transport received it: the event as
   * an object, or as a JSON string (the body of an SQS message or of an HTTP request), one event at
   * a time. `undefined` for anything that is not the verdict event of this driver's service, so a
   * transport that carries other events too asks each connection in turn (`scanners.receive`).
   *
   * A scan that ended without a verdict (`UNSUPPORTED`, `ACCESS_DENIED`, `FAILED`, `Not scanned`,
   * `Error`) is a verdict with `error`, a `ScannerSystemError` with the service's `reason`, not a
   * throw: such an event is answered, never retried. Nothing is sent and nothing is measured; the
   * event is only read.
   * @throws {DeveloperError} `leyyo.scanner.unsupported` for a driver without events,
   * `leyyo.scanner.event-array` for an array (an Event Grid delivery holds several events: pass them
   * one by one), `leyyo.scanner.invalid-event` for an event of the service without the object or
   * the result.
   * @throws {ScannerSystemError} `unknown-verdict` for a finding the driver should not give.
   */
  verdictOf(event: unknown): ObjectVerdict | undefined {
    this._assertSupported('event', this.canReadEvents);
    const given = scannerEventTool.parse(event);
    if (Array.isArray(given)) {
      throw new DeveloperError('leyyo.scanner.event-array', 'A scanner reads one event at a time', {
        connection: this.name,
        driver: this.tech,
        count: given.length,
        hint: 'An Event Grid delivery (and a batch of other transports) holds an array of events; each of them is a verdict of its own.',
        fix: 'Loop over the array and pass each event: for (const e of events) await scanners.receive(e).',
      });
    }
    if (typeof given !== 'object' || given === null || this.readEvent === undefined) {
      return undefined;
    }
    const read: EventFinding | undefined = this.readEvent(given);
    if (read === undefined) {
      return undefined;
    }
    if ('invalid' in read || !this._isObject(read.object)) {
      throw new DeveloperError(
        'leyyo.scanner.invalid-event',
        `An event of the scanning service of ${this.tech} lacks what a verdict needs`,
        {
          connection: this.name,
          driver: this.tech,
          field: 'invalid' in read ? read.invalid : 'object',
          hint: "The event has the type of the service's verdict event but not its object or its result; it may have been changed on its way (an envelope left around it, a transform of the rule).",
          fix: 'Pass the event as the service sent it: the body of the SQS message (message.Body), one event of the Event Grid array, with no transform of the EventBridge rule.',
        },
      );
    }
    if ('failure' in read) {
      return {
        object: read.object,
        engine: this.name,
        error: new ScannerSystemError({
          connection: this.name,
          driver: this.tech,
          op: 'event',
          reason: read.failure,
          ...(read.detail === undefined ? {} : { detail: read.detail }),
        }),
      };
    }
    return {
      object: read.object,
      engine: this.name,
      result: this._resultOf(read.finding, 'event'),
    };
  }

  /**
   * Turns an error of the driver's library into an error class of the package, the original as its
   * cause. An error of the platform comes back as it is.
   */
  mapError(e: unknown, op = 'native'): BaseError {
    if (e instanceof BaseError) {
      return e;
    }
    const cls = this.errorClassOf(e) ?? ScannerSystemError;
    return cls.from(e, { connection: this.name, driver: this.tech, op });
  }

  /**
   * The options, resolved once: those given in code, or the values of the config, read after the
   * config is loaded. Drivers read them when they open, never in their constructor.
   * @throws {ConfigLoadError}, {DeveloperError} `leyyo.core.config.wrong-config`.
   */
  protected resolved(): O {
    if (this._scannerResolved === undefined) {
      const read = sourceSettings.read(this._scannerSettings, { area: 'scanner', name: this.name });
      this._scannerResolved = 'options' in read ? read.options : this.toOptions(read.config);
    }
    return this._scannerResolved;
  }

  /**
   * The options of a config: the config itself by default, since the config class implements the
   * options interface (`C` = `O`). A driver whose config differs (`dsr.3.5`) turns it here.
   */
  protected toOptions(values: C): O {
    return values as unknown as O;
  }

  /** Whether `code` is one of Node's codes for a server that cannot be reached (`networkErrors`). */
  protected isNetworkCode(code: unknown): boolean {
    return typeof code === 'string' && networkErrors.codes.has(code);
  }

  /** What `.native(...)` gave the driver; `undefined` without it. */
  protected get library(): unknown {
    return this._scannerLibrary;
  }

  /**
   * The native client for a scan, opening a connection left for its first scan (`ensureOpen` of
   * its `connections` entry): concurrent first scans share one open, a failed open fails the scan
   * and the next one tries again. A connection its host never started (no `connections` entry) or
   * whose area stopped is not opened here.
   * @throws {ScannerUnavailableError} when the connection is not open, and the error of its open.
   */
  protected async ensureNative(op: string): Promise<N> {
    if (this._native === undefined) {
      await connections.find('scanner', this.name)?.ensureOpen();
    }
    return this.getOpenNative(op);
  }

  /**
   * The native client of an open connection.
   * @throws {ScannerUnavailableError} when the connection is not open.
   */
  protected getOpenNative(op: string): N {
    if (this._native === undefined) {
      throw new ScannerUnavailableError({ connection: this.name, driver: this.tech, op });
    }
    return this._native;
  }

  /** Creates the client of the driver and checks that the scanner answers; reads the options. */
  protected abstract open(): Promise<N>;
  /** Closes the client of the driver; scans on their way are given up. */
  protected abstract shut(native: N): Promise<void>;
  /** The cheapest call that proves the scanner answers, for `ping`. */
  protected abstract check(native: N): Promise<void>;
  /**
   * Scans the content with the scanner and gives its verdict (`clean` or `infected`). A stream is
   * read once; its chunks are `Uint8Array`s. Throws when the scanner gives no verdict, never
   * answers `clean` then. A driver that scans content implements it (`canScan`).
   */
  protected inspect?(native: N, source: ScanSource): Promise<ScanFinding>;
  /**
   * The scanner's verdict of a stored object: `clean`, `infected`, or `pending` while it has none
   * (not scanned yet, or still scanning). Throws when it cannot tell, never answers `clean` then. A
   * driver of a scanning service implements it (`canScanObject`).
   */
  protected inspectObject?(native: N, object: ScanObject): Promise<ScanFinding>;
  /**
   * Reads a verdict event of the driver's scanning service, given as an object (the base parses a
   * JSON string): `undefined` for an event that is not its verdict event, else the object with the
   * finding (`clean` or `infected`, with the threat names of the event), the reason the scan ended
   * without a verdict (`failure`), or the missing field of a malformed one (`invalid`). It never
   * throws for what it finds in the event, and never answers `clean` for a scan without a verdict.
   * A driver of a service that sends its verdicts implements it (`canReadEvents`).
   */
  protected readEvent?(event: object): EventFinding | undefined;
  /** The error class of a library error; `undefined` for `ScannerSystemError`. */
  protected abstract errorClassOf(e: unknown): ScannerErrorClass | undefined;

  /** `SCANNER_EAGER`, once the config is loaded. */
  private _scannerAreaEager(): boolean | undefined {
    return config.isLoaded ? config.get(ScannerConfig).eager : undefined;
  }

  /**
   * Tells the state of an optional connection the result of a failed call: only an error of the
   * package's own classes, never one that reached it from elsewhere (the caller's stream), so a
   * `ServiceUnavailableError` of another service never marks this connection down.
   */
  private _report(connection: { report(error?: unknown): void } | undefined, e: unknown): void {
    if (OWN_CLASSES.some((c) => e instanceof c)) {
      connection?.report(e);
    }
  }

  /**
   * The result of a driver's finding, for this connection. Fails closed: an unknown verdict is an
   * error, so is `pending` from a scan of content (it always ends with a verdict), and threats
   * under any other verdict make it `infected`.
   * @throws {ScannerSystemError} for a verdict the operation cannot give.
   */
  private _resultOf(finding: ScanFinding, op: 'scan' | 'scan-object' | 'event'): ScanResult {
    const threats = [...new Set(finding.threats)];
    const verdict = finding.verdict as string;
    const isKnown =
      verdict === 'clean' ||
      verdict === 'infected' ||
      (verdict === 'pending' && op === 'scan-object');
    if (!isKnown) {
      throw new ScannerSystemError({
        connection: this.name,
        driver: this.tech,
        op,
        reason: 'unknown-verdict',
      });
    }
    return {
      verdict: verdict === 'infected' || threats.length > 0 ? 'infected' : finding.verdict,
      threats,
      engines: [this.name],
    };
  }

  /** One look at an object: the driver's finding as a result, its errors mapped. */
  private async _lookAt(native: N, object: ScanObject): Promise<ScanResult> {
    let finding: ScanFinding;
    try {
      if (this.inspectObject === undefined) {
        throw this._unsupported('scan-object');
      }
      finding = await this.inspectObject(native, object);
    } catch (e) {
      throw this.mapError(e, 'scan-object');
    }
    return this._resultOf(finding, 'scan-object');
  }

  /** The developer error of an operation the driver does not implement. */
  private _unsupported(op: 'scan' | 'scan-object' | 'event'): DeveloperError {
    const method = METHODS[op];
    return new DeveloperError(
      'leyyo.scanner.unsupported',
      `Scanner ${this.tech} does not support ${method}`,
      {
        connection: this.name,
        driver: this.tech,
        op,
        hint: 'A driver scans content (scan), gives the verdict of an object a scanning service watches (scanObject), reads the verdict events of that service (verdictOf), or several of them; canScan, canScanObject and canReadEvents tell which.',
        fix: `Use a driver that supports ${method}; scanners.scan, scanners.scanObject and scanners.receive pick the connections that support it.`,
      },
    );
  }

  /** Whether a driver's object has a bucket and a key, texts that are not empty. */
  private _isObject(object: ScanObject): boolean {
    const isText = (v: unknown): boolean => typeof v === 'string' && v.length > 0;
    return (
      isText(object.bucket) &&
      isText(object.key) &&
      (object.version === undefined || isText(object.version))
    );
  }

  /**
   * Checks that the driver supports an operation.
   * @throws {DeveloperError} `leyyo.scanner.unsupported`.
   */
  private _assertSupported(op: 'scan' | 'scan-object' | 'event', isSupported: boolean): void {
    if (!isSupported) {
      throw this._unsupported(op);
    }
  }

  /**
   * Checks an object: a bucket and a key, texts that are not empty, and a version that is one when
   * given.
   * @throws {DeveloperError} `leyyo.scanner.invalid-object`.
   */
  private _assertObject(object: unknown): void {
    const isText = (v: unknown): boolean => typeof v === 'string' && v.length > 0;
    const o = (typeof object === 'object' && object !== null ? object : {}) as Partial<
      Record<keyof ScanObject, unknown>
    >;
    if (!isText(o.bucket) || !isText(o.key) || (o.version !== undefined && !isText(o.version))) {
      throw new DeveloperError(
        'leyyo.scanner.invalid-object',
        'An object to scan has a bucket and a key',
        {
          connection: this.name,
          driver: this.tech,
          hint: 'scanObject reads the verdict of one stored object: its bucket (or container), its key and, for a versioned storage, its version.',
          fix: "Pass { bucket: 'uploads', key: 'avatars/42.png' }, with version only when the storage keeps versions.",
        },
      );
    }
  }

  /**
   * A waiting option of `scanObject`: its default when missing, else a finite number, 0 or more.
   * @throws {DeveloperError} `leyyo.scanner.invalid-wait`.
   */
  private _waitOption(value: number | undefined, option: string, fallback: number): number {
    if (value === undefined) {
      return fallback;
    }
    if (!Number.isFinite(value) || value < 0) {
      throw new DeveloperError(
        'leyyo.scanner.invalid-wait',
        `${option} of scanObject is 0 or more`,
        {
          connection: this.name,
          driver: this.tech,
          option,
          hint: 'waitMs is how long scanObject waits for a verdict, pollMs the time between two looks; both are milliseconds.',
          fix: `Give ${option} as a finite number of milliseconds, 0 or more, or leave it out.`,
        },
      );
    }
    return value;
  }

  /**
   * Checks the content: bytes, or an async iterable of bytes.
   * @throws {DeveloperError} `leyyo.scanner.invalid-source`.
   */
  private _assertSource(source: unknown): void {
    const isIterable =
      typeof source === 'object' &&
      source !== null &&
      typeof (source as Partial<AsyncIterable<unknown>>)[Symbol.asyncIterator] === 'function';
    if (!(source instanceof Uint8Array) && !isIterable) {
      throw new DeveloperError(
        'leyyo.scanner.invalid-source',
        'A scan takes bytes or an async iterable of bytes',
        {
          connection: this.name,
          driver: this.tech,
          type: typeof source,
          hint: 'A scanner reads the content as bytes: a Buffer or Uint8Array, or a stream of them.',
          fix: 'Pass a Buffer, a Uint8Array or a Readable of bytes (fs.createReadStream(path)); encode a text first (Buffer.from(text)).',
        },
      );
    }
  }

  /**
   * The caller's stream as the driver reads it: each chunk checked, and an error of the stream
   * kept, so `scan` gives it back as it is instead of mapping it to a scanner error.
   * @yields {Uint8Array} the chunks of the stream, as they come.
   */
  private async *_watch(
    source: AsyncIterable<Uint8Array>,
    failure: SourceFailure,
  ): AsyncGenerator<Uint8Array, void, undefined> {
    try {
      for await (const chunk of source as AsyncIterable<unknown>) {
        if (!(chunk instanceof Uint8Array)) {
          throw new DeveloperError(
            'leyyo.scanner.invalid-chunk',
            'A stream to scan gives byte chunks',
            {
              connection: this.name,
              driver: this.tech,
              type: typeof chunk,
              hint: 'A stream in text mode (an encoding set) gives strings; a scanner reads bytes.',
              fix: 'Read the stream without an encoding (fs.createReadStream(path), no { encoding }), or pass Buffer.from(text).',
            },
          );
        }
        yield chunk;
      }
    } catch (e) {
      failure.isFailed = true;
      failure.error = e;
      throw e;
    }
  }
}
