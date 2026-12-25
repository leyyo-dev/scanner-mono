import { createConnection, type Socket, type TcpNetConnectOpts } from 'node:net';
import {
  ScannerSystemError,
  ScannerTimeoutError,
  ScannerUnavailableError,
  ScanTooLargeError,
  type ScanFinding,
  type ScanSource,
} from '@leyyo/scanner';

/**
 * The socket options of Node.js that `.native(...)` takes: how the TCP connection to clamd is
 * made. The host and the port are the options'.
 */
export type ScannerClamavNative = Pick<
  TcpNetConnectOpts,
  | 'family'
  | 'localAddress'
  | 'localPort'
  | 'lookup'
  | 'noDelay'
  | 'keepAlive'
  | 'keepAliveInitialDelay'
  | 'autoSelectFamily'
>;

/** What a `ClamdClient` needs: where clamd is, its limits and the name of the connection. */
export interface ClamdClientOptions {
  /** The name of the connection, for the errors. */
  readonly connection: string;
  /** The technology of the driver (`tech` of the base), for the errors. */
  readonly driver: string;
  readonly host: string;
  readonly port: number;
  /** How long clamd may stay silent; `0` for no limit. */
  readonly connectTimeoutMs: number;
  readonly timeoutMs: number;
  /** The largest chunk of `INSTREAM`. */
  readonly chunkBytes: number;
  /** The socket options of `.native(...)`. */
  readonly socket: ScannerClamavNative | undefined;
}

/** The longest answer clamd gives; a longer one is not clamd's. */
const MAX_ANSWER_BYTES = 4096;

/** The command prefix and terminator of the null-terminated form (`z`) of clamd's commands. */
const PING = Buffer.from('zPING\0', 'latin1');
const INSTREAM = Buffer.from('zINSTREAM\0', 'latin1');
/** The chunk of length 0 that ends the content of `INSTREAM`. */
const END = Buffer.alloc(4);

/** `stream: <name> FOUND`: the threat clamd found. */
const FOUND = /^stream: (.+) FOUND$/;
/** clamd's answer when the content passed `StreamMaxLength`. */
const TOO_LARGE = /size limit exceeded/i;

/** One command: its name for the errors, and how it sends what follows the connect. */
interface Exchange {
  readonly op: 'ping' | 'scan';
  readonly send: (socket: Socket, isDone: () => boolean) => Promise<void>;
}

/**
 * A client of clamd's TCP protocol, with Node.js only: one TCP connection per command, the
 * null-terminated commands (`zPING`, `zINSTREAM`), the content in chunks of a 4-byte big-endian
 * length and the bytes, ended by a chunk of length 0. It never logs the content and never puts it
 * into an error. The `native` of `ScannerClamav`.
 */
export class ClamdClient {
  private readonly _options: ClamdClientOptions;
  /** The connections of the commands on their way, destroyed by `close`. */
  private readonly _sockets = new Set<Socket>();

  /** Takes where clamd is and the limits; connects only for a command. */
  constructor(options: ClamdClientOptions) {
    this._options = options;
  }

  /** Where the client connects: `host:port`. */
  get address(): string {
    return `${this._options.host}:${String(this._options.port)}`;
  }

  /**
   * Asks clamd `PING`; resolves on its `PONG`.
   * @throws {ScannerTimeoutError}, {ScannerSystemError}, and Node's network errors of a server
   * that cannot be reached (the driver maps them to `ScannerUnavailableError`).
   */
  async ping(): Promise<void> {
    const answer = await this._exchange({
      op: 'ping',
      send: (socket) => this._write(socket, PING),
    });
    if (answer !== 'PONG') {
      throw new ScannerSystemError({
        connection: this._options.connection,
        driver: this._options.driver,
        op: 'ping',
        reason: 'unexpected-answer',
        answer,
      });
    }
  }

  /**
   * Sends the content with `INSTREAM` and reads clamd's verdict: `stream: OK` is clean,
   * `stream: <name> FOUND` infected with that threat.
   * @throws {ScanTooLargeError} past clamd's `StreamMaxLength`, {ScannerTimeoutError},
   * {ScannerSystemError} for any other answer or a connection dropped before the answer, the error
   * of the caller's stream as it is, and Node's network errors of a server that cannot be reached.
   */
  async scan(source: ScanSource): Promise<ScanFinding> {
    const answer = await this._exchange({
      op: 'scan',
      send: (socket, isDone) => this._stream(socket, source, isDone),
    });
    if (answer === 'stream: OK') {
      return { verdict: 'clean', threats: [] };
    }
    const found = FOUND.exec(answer);
    if (found?.[1] !== undefined) {
      return { verdict: 'infected', threats: [found[1]] };
    }
    const params = {
      connection: this._options.connection,
      driver: this._options.driver,
      op: 'scan',
    };
    if (TOO_LARGE.test(answer)) {
      throw new ScanTooLargeError(params);
    }
    throw new ScannerSystemError({ ...params, reason: 'unexpected-answer', answer });
  }

  /** Destroys the connections of the commands on their way; they fail. */
  close(): void {
    for (const socket of this._sockets) {
      socket.destroy();
    }
    this._sockets.clear();
  }

  /**
   * Runs one command on a connection of its own and gives clamd's answer without its terminator.
   * Before the connect, an error is Node's (refused, unknown host) and a silence is
   * `ScannerUnavailableError`; after it, a silence is `ScannerTimeoutError` and a connection that
   * drops or closes before the answer is `ScannerSystemError`, so content clamd cut short (a write
   * after its size limit) never marks the connection down. An answer that came wins over a drop.
   */
  private _exchange(exchange: Exchange): Promise<string> {
    const { connection, driver, host, port, connectTimeoutMs, timeoutMs } = this._options;
    const { op } = exchange;
    return new Promise<string>((resolve, reject) => {
      const socket = createConnection({ ...this._options.socket, host, port });
      this._sockets.add(socket);
      let isConnected = false;
      let isSettled = false;
      let answer = Buffer.alloc(0);
      const settle = (error: unknown): void => {
        if (isSettled) {
          return;
        }
        isSettled = true;
        this._sockets.delete(socket);
        socket.destroy();
        if (error === undefined) {
          resolve(this._textOf(answer));
        } else {
          // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- the error of the caller's stream goes back as it is
          reject(error);
        }
      };
      const closed = (): unknown =>
        answer.length > 0
          ? undefined
          : new ScannerSystemError({ connection, driver, op, reason: 'closed-without-answer' });
      // Node's own timer: how long the socket may be silent, from its creation on.
      socket.setTimeout(connectTimeoutMs);
      // Listened to on its own: `setTimeout(0, listener)` would drop the listener for good.
      socket.on('timeout', () => {
        settle(
          isConnected
            ? new ScannerTimeoutError({ connection, driver, op, timeoutMs })
            : new ScannerUnavailableError({ connection, driver, op, reason: 'connect-timeout' }),
        );
      });
      socket.on('connect', () => {
        isConnected = true;
        socket.setTimeout(timeoutMs);
        exchange
          .send(socket, () => isSettled)
          .catch((e: unknown) => {
            settle(e);
          });
      });
      socket.on('data', (chunk: Buffer) => {
        answer = Buffer.concat([answer, chunk]);
        if (answer.includes(0)) {
          settle(undefined);
        } else if (answer.length > MAX_ANSWER_BYTES) {
          settle(new ScannerSystemError({ connection, driver, op, reason: 'answer-too-long' }));
        }
      });
      socket.on('end', () => {
        settle(closed());
      });
      socket.on('close', () => {
        settle(closed());
      });
      socket.on('error', (e) => {
        if (answer.length > 0) {
          settle(undefined);
        } else {
          settle(
            isConnected
              ? ScannerSystemError.from(e, { connection, driver, op, reason: 'dropped' })
              : e,
          );
        }
      });
    });
  }

  /**
   * Sends `INSTREAM`, the content in chunks of at most `chunkBytes` (never one of length 0, which
   * would end it) and the end. Stops when the command settled (an early answer, a timeout); the
   * caller's stream is closed then.
   */
  private async _stream(socket: Socket, source: ScanSource, isDone: () => boolean): Promise<void> {
    await this._write(socket, INSTREAM);
    const parts: Iterable<Uint8Array> | AsyncIterable<Uint8Array> =
      source instanceof Uint8Array ? [source] : source;
    const size = this._options.chunkBytes;
    for await (const part of parts) {
      for (let start = 0; start < part.length; start += size) {
        if (isDone()) {
          return;
        }
        const piece = part.subarray(start, start + size);
        const length = Buffer.alloc(4);
        length.writeUInt32BE(piece.length);
        await this._write(socket, Buffer.concat([length, piece]));
      }
      if (isDone()) {
        return;
      }
    }
    await this._write(socket, END);
  }

  /**
   * Writes to the socket and waits while its buffer is full; resolves when the socket closes too,
   * since the command settles on its own then.
   */
  private _write(socket: Socket, bytes: Uint8Array): Promise<void> {
    if (socket.destroyed || socket.write(bytes)) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      const done = (): void => {
        socket.off('drain', done);
        socket.off('close', done);
        resolve();
      };
      socket.on('drain', done);
      socket.on('close', done);
    });
  }

  /** clamd's answer as text, without its terminator and the blanks around it. */
  private _textOf(answer: Buffer): string {
    const end = answer.indexOf(0);
    return answer
      .subarray(0, end < 0 ? answer.length : end)
      .toString('utf8')
      .trim();
  }
}
