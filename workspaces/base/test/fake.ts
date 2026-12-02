import type { HookSet } from '@leyyo/core';
import {
  ScannerBase,
  ScannerSetup,
  ScannerTimeoutError,
  ScannerUnavailableError,
  type ScanFinding,
  type ScannerErrorClass,
  type ScannerHook,
  type ScannerOptions,
  type ScannerSettings,
  type ScanSource,
} from '@leyyo/scanner';

/** A fake native client: what was called, and what the next scan answers or throws. */
export interface FakeClient {
  readonly calls: string[];
  next?: ScanFinding | Error | undefined;
  /** How many bytes the last scan read. */
  read: number;
}

/** The kinds of the fake library's errors. */
type FakeKind = 'unavailable' | 'timeout' | 'other';

/** An error of the fake library, with the kind the fake maps it by. */
export type FakeLibraryError = Error & { readonly fakeKind: FakeKind };

/** A new error of the fake library (tests may create native errors, never extend them). */
export function fakeLibraryError(kind: FakeKind, message = ''): FakeLibraryError {
  return Object.assign(new Error(message), { fakeKind: kind });
}

/** Whether `e` is an error of the fake library. */
function isFakeLibraryError(e: unknown): e is FakeLibraryError {
  return e instanceof Error && 'fakeKind' in e;
}

/** The setup of `FakeScanner`: `.configure({})`, `.attach()`. */
export class FakeSetup extends ScannerSetup<FakeScanner, ScannerOptions> {}

/** A scanner driver over the fake client, for the tests of the base. */
export class FakeScanner extends ScannerBase<FakeClient> {
  /** When set, `open` fails with it. */
  failOpen: Error | undefined;
  /** When set, the open client's scanner does not answer, as after a network cut or a restart. */
  isDropped = false;

  static create(name?: string): FakeSetup {
    return new FakeSetup(
      name,
      (settings, n, _library, hooks) => new FakeScanner(n, settings, hooks),
      undefined,
    );
  }

  protected constructor(
    name: string,
    settings: ScannerSettings<ScannerOptions, ScannerOptions>,
    hooks: HookSet<ScannerHook> | undefined,
  ) {
    super('fake', name, settings, undefined, hooks);
  }

  /** The options, as the driver reads them when it opens. */
  get options(): ScannerOptions {
    return this.resolved();
  }

  /** When set, `open` waits for it before it gives its client. */
  openGate: Promise<void> | undefined;
  /** Every client `open` gave, in order. */
  readonly openedClients: FakeClient[] = [];

  protected async open(): Promise<FakeClient> {
    if (this.failOpen !== undefined) {
      throw this.failOpen;
    }
    await this.openGate;
    const client: FakeClient = { calls: [], read: 0 };
    this.openedClients.push(client);
    return client;
  }

  protected shut(native: FakeClient): Promise<void> {
    native.calls.push('shut');
    return Promise.resolve();
  }

  protected check(native: FakeClient): Promise<void> {
    if (this.isDropped) {
      return Promise.reject(fakeLibraryError('unavailable', 'dropped'));
    }
    native.calls.push('check');
    return Promise.resolve();
  }

  protected override async inspect(native: FakeClient, source: ScanSource): Promise<ScanFinding> {
    if (this.isDropped) {
      throw fakeLibraryError('unavailable', 'dropped');
    }
    native.calls.push('scan');
    let read = 0;
    if (source instanceof Uint8Array) {
      read = source.length;
    } else {
      for await (const chunk of source) {
        read += chunk.length;
      }
    }
    native.read = read;
    const next = native.next ?? { verdict: 'clean', threats: [] };
    native.next = undefined;
    if (next instanceof Error) {
      throw next;
    }
    return next;
  }

  protected errorClassOf(e: unknown): ScannerErrorClass | undefined {
    if (!isFakeLibraryError(e)) {
      return undefined;
    }
    return e.fakeKind === 'unavailable'
      ? ScannerUnavailableError
      : e.fakeKind === 'timeout'
        ? ScannerTimeoutError
        : undefined;
  }
}

/** Another driver class, for the class checks of the pool. */
export class OtherScanner extends FakeScanner {
  static override create(name?: string): FakeSetup {
    return new FakeSetup(
      name,
      (settings, n, _library, hooks) => new OtherScanner(n, settings, hooks),
      undefined,
    );
  }
}

/** The content as a stream of one chunk each. */
export async function* streamOf(...chunks: unknown[]): AsyncGenerator<Uint8Array> {
  for (const chunk of chunks) {
    await Promise.resolve();
    yield chunk as Uint8Array;
  }
}
