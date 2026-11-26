import { createServer, type AddressInfo, type Server, type Socket } from 'node:net';

/** How the fake clamd answers. */
export interface FakeClamdBehaviour {
  /** The answer to `PING`; `PONG` by default. */
  pong?: string;
  /** The answer to the content of `INSTREAM`; by default `FOUND` for content with `VIRUS`, else `OK`. */
  answer?: (content: Buffer) => string;
  /** Past this many bytes of content it answers the size limit and closes, as clamd does. */
  maxBytes?: number;
  /** Never answers `INSTREAM`. */
  isSilent?: boolean;
}

/** What the fake clamd saw of one `INSTREAM`. */
interface FakeStream {
  /** The lengths of the chunks, in order, without the final chunk of length 0. */
  readonly chunks: number[];
  /** The content, joined. */
  content: Buffer;
  /** Whether the chunk of length 0 that ends the content came. */
  isEnded: boolean;
}

/** A clamd on a port of localhost that speaks the parts of its protocol the driver uses. */
export interface FakeClamd {
  readonly port: number;
  /** The commands it got, in order (`zPING`, `zINSTREAM`). */
  readonly commands: string[];
  /** Every `INSTREAM` it got. */
  readonly streams: FakeStream[];
  /** How it answers; may be changed between calls. */
  behaviour: FakeClamdBehaviour;
  /** Stops listening and drops its connections. */
  close(): Promise<void>;
}

/** The default verdict: content with `VIRUS` is infected. */
const verdictOf = (content: Buffer): string =>
  content.includes('VIRUS') ? 'stream: Fake.Virus-1 FOUND' : 'stream: OK';

/** Starts a fake clamd on a free port of localhost. */
export async function startFakeClamd(behaviour: FakeClamdBehaviour = {}): Promise<FakeClamd> {
  const sockets = new Set<Socket>();
  const fake: FakeClamd = {
    port: 0,
    commands: [],
    streams: [],
    behaviour,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) {
          socket.destroy();
        }
        server.close(() => {
          resolve();
        });
      }),
  };
  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => undefined);
    let buffer = Buffer.alloc(0);
    let stream: FakeStream | undefined;
    socket.on('data', (data: Buffer) => {
      buffer = Buffer.concat([buffer, data]);
      if (stream === undefined) {
        const end = buffer.indexOf(0);
        if (end < 0) {
          return;
        }
        const command = buffer.subarray(0, end).toString('latin1');
        buffer = buffer.subarray(end + 1);
        fake.commands.push(command);
        if (command === 'zPING') {
          socket.end(`${fake.behaviour.pong ?? 'PONG'}\0`);
          return;
        }
        if (command !== 'zINSTREAM') {
          socket.end('UNKNOWN COMMAND\0');
          return;
        }
        stream = { chunks: [], content: Buffer.alloc(0), isEnded: false };
        fake.streams.push(stream);
      }
      // The chunks: a 4-byte big-endian length, then the bytes; length 0 ends the content.
      while (buffer.length >= 4 && !stream.isEnded) {
        const length = buffer.readUInt32BE(0);
        if (length === 0) {
          stream.isEnded = true;
          buffer = buffer.subarray(4);
          break;
        }
        if (buffer.length < 4 + length) {
          return;
        }
        stream.chunks.push(length);
        stream.content = Buffer.concat([stream.content, buffer.subarray(4, 4 + length)]);
        buffer = buffer.subarray(4 + length);
        const max = fake.behaviour.maxBytes;
        if (max !== undefined && stream.content.length > max) {
          socket.end('INSTREAM size limit exceeded. ERROR\0');
          return;
        }
      }
      if (stream.isEnded && fake.behaviour.isSilent !== true) {
        socket.end(`${(fake.behaviour.answer ?? verdictOf)(stream.content)}\0`);
      }
    });
  });
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });
  return Object.assign(fake, { port: (server.address() as AddressInfo).port });
}

/** A port of localhost nobody listens on: one that was free a moment ago. */
export async function closedPort(): Promise<number> {
  const fake = await startFakeClamd();
  const port = fake.port;
  await fake.close();
  return port;
}
