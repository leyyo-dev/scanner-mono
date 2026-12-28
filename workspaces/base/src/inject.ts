import { builtin, connections, registry } from '@leyyo/core';
import type { ScannerBase } from './base.ts';
import { FQN } from './leyyo/namespace.ts';
import { scanners, type ScannerBaseClass } from './pool.ts';

/** What `@InjectScanner` was given. */
interface InjectScannerOptions {
  readonly cls?: ScannerBaseClass<ScannerBase>;
  readonly name?: string;
}

const injectScannerDef = builtin(FQN.of('InjectScanner'), () =>
  registry.define<InjectScannerOptions, 'accessor'>({
    fqn: FQN.of('InjectScanner'),
    targets: ['accessor'],
    category: 'di',
    tags: ['scanner'],
    replace: ({ cls, name }) => ({
      get(this: object): ScannerBase {
        const connection = cls === undefined ? scanners.get(name) : scanners.get(cls, name);
        // The class that injects it uses it (`usedBy` of /infra/ready).
        connections.find('scanner', connection.name)?.use(this.constructor.name);
        return connection;
      },
    }),
  }),
);

/** The accessor decorator of `@InjectScanner`. */
type ScannerAccessorDecorator<T> = <This>(
  target: ClassAccessorDecoratorTarget<This, T>,
  context: ClassAccessorDecoratorContext<This, T>,
) => ClassAccessorDecoratorResult<This, T>;

/**
 * Injects a scanner connection of the pool, read on every access, so the order of setup and
 * bootstrap does not matter: `@InjectScanner('uploads') accessor uploads!: ScannerBase`, typed with
 * `@InjectScanner(ScannerClamav, 'uploads') accessor clamav!: ScannerClamav`. Without a name it is
 * `main`; a missing connection, or one of another class, throws on access.
 */
export const InjectScanner = injectScannerDef.factory(
  <D extends ScannerBase = ScannerBase>(
    clsOrName?: ScannerBaseClass<D> | string,
    name?: string,
  ): ScannerAccessorDecorator<D> => {
    const options: InjectScannerOptions =
      typeof clsOrName === 'string'
        ? { name: clsOrName }
        : clsOrName === undefined
          ? {}
          : { cls: clsOrName, ...(name === undefined ? {} : { name }) };
    return injectScannerDef.decorate(options) as unknown as ScannerAccessorDecorator<D>;
  },
);
