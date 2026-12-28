import {
  Config,
  Field,
  Port,
  Sealed,
  TransportInsecureConfig,
  type TransportInsecure,
} from '@leyyo/core';
import type { ScannerOptions } from '@leyyo/scanner';
import { FQN } from '../leyyo/namespace.ts';

/** The FQN of `ScannerClamavConfig`, its token in `.configure(...)`. */
export const SCANNER_CLAMAV_CONFIG = FQN.of('ScannerClamavConfig');

/** The port clamd listens on by default (`TCPSocket` of `clamd.conf`). */
export const SCANNER_CLAMAV_DEFAULT_PORT = 3310;

/**
 * The options of a ClamAV connection: where clamd listens on TCP and how a scan is sent. The socket
 * options of Node.js (`family`, `localAddress`, `keepAlive`) go to `.native(...)`.
 */
export interface ScannerClamavOptions extends ScannerOptions {
  /** clamd's host name or address. */
  readonly host: string;
  /** clamd's TCP port; `3310` when missing. */
  readonly port?: number | undefined;
  /**
   * The exception from the transport policy of `@leyyo/core` (common-1660): clamd speaks plain TCP
   * (no TLS), so the content goes in plain text; a clamd off loopback (`localhost`, `127.0.0.1`,
   * `::1`: a sidecar, a container on the machine) is reached only with `insecure: { reason }` or
   * from the trusted network of the deployment (`TRANSPORT_TRUSTED_HOSTS`). The reason is required
   * in `staging` and `production`.
   */
  readonly insecure?: TransportInsecure | undefined;
  /**
   * How long opening the TCP connection may take, for every scan and health check; 10 seconds when
   * missing, `0` leaves it to the operating system. Its own limit, so an address nothing answers
   * on never holds an upload as long as a slow scan may.
   */
  readonly connectTimeoutMs?: number | undefined;
  /**
   * How long clamd may stay silent once connected: while it reads the content, and between the
   * last byte and its answer; 120 seconds when missing (clamd's own `ReadTimeout`), `0` for no
   * limit.
   */
  readonly timeoutMs?: number | undefined;
  /**
   * The largest chunk of the content sent at once (`INSTREAM`); 64 KiB when missing. It must stay
   * below clamd's `StreamMaxLength`.
   */
  readonly chunkBytes?: number | undefined;
}

/**
 * The config of a ClamAV connection, `SCANNER_CLAMAV_*`, read only when a connection uses it
 * (`.configure(SCANNER_CLAMAV_CONFIG)`); a connection named `uploads` reads
 * `SCANNER_CLAMAV_UPLOADS_*`. clamd's clients read no environment variable, so there are no
 * aliases. The host and the port never change while running; the timeout and the chunk size are
 * tuning fields.
 */
@Config(SCANNER_CLAMAV_CONFIG, { prefix: 'SCANNER_CLAMAV', onDemand: true })
export class ScannerClamavConfig implements ScannerClamavOptions {
  /** `SCANNER_CLAMAV_HOST`: clamd's host name or address. */
  @Field('leyyo.core.PlainText')
  @Sealed()
  host!: string;
  /** `SCANNER_CLAMAV_PORT`: clamd's TCP port; `3310` when missing. */
  @Field('leyyo.core.Integer | undefined')
  @Port()
  @Sealed()
  port: number | undefined;
  /** `SCANNER_CLAMAV_INSECURE_REASON`: the exception from the transport policy, with its reason. */
  @Field(TransportInsecureConfig)
  @Sealed()
  insecure!: TransportInsecureConfig;
  /** `SCANNER_CLAMAV_CONNECT_TIMEOUT_MS`: how long the TCP connect may take; 10 s when missing. */
  @Field('leyyo.core.Integer | undefined')
  connectTimeoutMs: number | undefined;
  /** `SCANNER_CLAMAV_TIMEOUT_MS`: how long clamd may stay silent; 120 s when missing, `0` for no limit. */
  @Field('leyyo.core.Integer | undefined')
  timeoutMs: number | undefined;
  /** `SCANNER_CLAMAV_CHUNK_BYTES`: the largest chunk sent at once; 64 KiB when missing. */
  @Field('leyyo.core.Integer | undefined')
  chunkBytes: number | undefined;
  /**
   * `SCANNER_CLAMAV_EAGER`: whether the connection opens at start; off when missing, so it opens on its first
   * scan. `SCANNER_EAGER` wins over it.
   */
  @Field('boolean | undefined')
  eager: boolean | undefined;
}
