import { DeveloperError, transportPolicy, type HookSet } from '@leyyo/core';
import {
  ScannerBase,
  ScannerSetup,
  ScannerUnavailableError,
  type ScanFinding,
  type ScannerErrorClass,
  type ScannerHook,
  type ScannerSettings,
  type ScanSource,
} from '@leyyo/scanner';
import { ClamdClient, type ScannerClamavNative } from './clamd-client.ts';
import {
  SCANNER_CLAMAV_DEFAULT_PORT,
  ScannerClamavConfig,
  type ScannerClamavOptions,
} from './config/clamav.config.ts';

/** How long clamd may stay silent by default: 120 seconds, clamd's own `ReadTimeout`. */
const DEFAULT_TIMEOUT_MS = 120_000;

/** How long the TCP connect may take by default: 10 seconds. */
const DEFAULT_CONNECT_TIMEOUT_MS = 10_000;

/** The largest chunk of `INSTREAM` by default: 64 KiB. */
const DEFAULT_CHUNK_BYTES = 64 * 1024;

/** The setup of `ScannerClamav`: `.configure(...)`, `.native(...)` with Node's socket options, `.attach()`. */
export class ScannerClamavSetup extends ScannerSetup<
  ScannerClamav,
  ScannerClamavOptions,
  ScannerClamavOptions,
  ScannerClamavNative
> {}

/**
 * Virus scanning with ClamAV's daemon, clamd, over its TCP protocol, with Node.js only:
 * `ScannerClamav.configure(SCANNER_CLAMAV_CONFIG)` reads `SCANNER_CLAMAV_*`,
 * `.configure({ host, port })` takes the options.
 *
 * Every scan opens a TCP connection of its own and sends the content with `INSTREAM`, in chunks of
 * at most `chunkBytes`, so a stream is scanned while it is read and never held in memory. Opening
 * the connection and the health check send `PING`. clamd's answer gives the verdict: `stream: OK`
 * is clean, `stream: <name> FOUND` infected with that threat. Content past clamd's
 * `StreamMaxLength` is `ScanTooLargeError`; a refused or unreachable clamd
 * `ScannerUnavailableError`; a silence longer than `timeoutMs` `ScannerTimeoutError`; anything else
 * `ScannerSystemError`. It fails closed: no failure gives `clean`.
 */
export class ScannerClamav extends ScannerBase<ClamdClient, ScannerClamavOptions> {
  /** The setup of a ClamAV connection. */
  static create(name?: string): ScannerClamavSetup {
    return new ScannerClamavSetup(
      name,
      (settings, n, library, hooks) => new ScannerClamav(n, settings, library, hooks),
      ScannerClamavConfig,
    );
  }

  protected constructor(
    name: string,
    settings: ScannerSettings<ScannerClamavOptions, ScannerClamavOptions>,
    library: ScannerClamavNative | undefined,
    hooks: HookSet<ScannerHook> | undefined,
  ) {
    super('clamav', name, settings, library, hooks);
  }

  /**
   * Makes the client from the options and asks clamd `PING`, so an unreachable clamd fails here.
   * Reports the connection to the transport policy of `@leyyo/core` (common-1660) first: clamd
   * speaks plain TCP, so it goes to a loopback clamd, or with an exception (`insecure`).
   * @throws {DeveloperError} `leyyo.core.transport.refused` off loopback without an exception,
   * `leyyo.core.transport.no-reason` for an exception without a reason in `staging` or
   * `production`.
   */
  protected async open(): Promise<ClamdClient> {
    const options = this.resolved();
    const { host } = options;
    const port = options.port ?? SCANNER_CLAMAV_DEFAULT_PORT;
    transportPolicy.check({
      kind: 'clamav',
      name: this.name,
      address: `${host.includes(':') ? `[${host}]` : host}:${String(port)}`,
      tls: 'none',
      hasCredentials: false,
      insecure: options.insecure,
      setting:
        'SCANNER_CLAMAV_HOST (clamd on loopback: a sidecar or a container on the machine), or SCANNER_CLAMAV_INSECURE_REASON',
    });
    const client = new ClamdClient({
      connection: this.name,
      driver: this.tech,
      host: options.host,
      port: options.port ?? SCANNER_CLAMAV_DEFAULT_PORT,
      connectTimeoutMs: this._limitOf(
        'connectTimeoutMs',
        options.connectTimeoutMs,
        DEFAULT_CONNECT_TIMEOUT_MS,
        0,
      ),
      timeoutMs: this._limitOf('timeoutMs', options.timeoutMs, DEFAULT_TIMEOUT_MS, 0),
      chunkBytes: this._limitOf('chunkBytes', options.chunkBytes, DEFAULT_CHUNK_BYTES, 1),
      socket: this.library as ScannerClamavNative | undefined,
    });
    await client.ping();
    return client;
  }

  protected shut(native: ClamdClient): Promise<void> {
    native.close();
    return Promise.resolve();
  }

  protected check(native: ClamdClient): Promise<void> {
    return native.ping();
  }

  protected override inspect(native: ClamdClient, source: ScanSource): Promise<ScanFinding> {
    return native.scan(source);
  }

  /** Node's errors of a clamd that cannot be reached (refused, reset, unknown host). */
  protected errorClassOf(e: unknown): ScannerErrorClass | undefined {
    const code = typeof e === 'object' && e !== null ? (e as { code?: unknown }).code : undefined;
    return this.isNetworkCode(code) ? ScannerUnavailableError : undefined;
  }

  /**
   * A whole number of the options, at least `min`; the default when missing.
   * @throws {DeveloperError} `leyyo.scanner.clamav.invalid-option`.
   */
  private _limitOf(
    option: string,
    value: number | undefined,
    fallback: number,
    min: number,
  ): number {
    if (value === undefined) {
      return fallback;
    }
    if (!Number.isInteger(value) || value < min) {
      throw new DeveloperError(
        'leyyo.scanner.clamav.invalid-option',
        `${option} of a ClamAV connection is a whole number of at least ${String(min)}`,
        {
          connection: this.name,
          driver: this.tech,
          option,
          hint: 'connectTimeoutMs and timeoutMs are in milliseconds (0 for no limit); chunkBytes is the size of one chunk of INSTREAM, 1 or more.',
          fix: `Give ${option} a whole number of at least ${String(min)}, or leave it out for the default.`,
        },
      );
    }
    return value;
  }
}
