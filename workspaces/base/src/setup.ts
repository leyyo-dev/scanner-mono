import {
  attachGuard,
  type ConfigClass,
  type ConfigRef,
  connections,
  DeveloperError,
  HookSet,
  type HookTransport,
  setupChecks,
  sourceSettings,
  type TransportHookOptions,
} from '@leyyo/core';
import { SCANNER_DEFAULT_NAME, type ScannerBase, type ScannerSettings } from './base.ts';
import type { ScannerHook } from './hooks.ts';
import { scanners } from './pool.ts';

// The pool with the methods the package uses itself.

/**
 * Creates a scanner connection from where its settings come from, its name, `.native(...)` and its
 * own hooks (`.hook(...)`), which the driver passes on to `ScannerBase`.
 */
export type ScannerFactory<D extends ScannerBase, O extends object, C extends object, L> = (
  settings: ScannerSettings<O, C>,
  name: string,
  native: L | undefined,
  hooks: HookSet<ScannerHook> | undefined,
) => D;

/**
 * What only the packages of leyyo use of a setup (`nam.1.6`).
 * @internal
 */
export interface ScannerSetupLeyyo<D extends ScannerBase> {
  /**
   * Creates the connection without adding it to the pool, for a package that owns it: no
   * `attachGuard`, no name in `scanners`; the package opens and closes it.
   * @throws {DeveloperError} `leyyo.scanner.missing-options`, `leyyo.core.config.no-config`,
   * `leyyo.core.setup.attached`.
   */
  build(): D;
}

/**
 * The setup of a scanner connection: `.configure(...)` (required), `.native(...)`, `.hook(...)` and
 * `.optional()` (optional), `.attach()` (optional). Each method but `.hook(...)` is called at most
 * once; a setup is attached once, and one left without `.attach()` is attached at the start. `L` is
 * the type of the library's own options.
 */
export class ScannerSetup<
  D extends ScannerBase,
  O extends object,
  C extends object = O,
  L = never,
> {
  private readonly _name: string;
  private readonly _create: ScannerFactory<D, O, C, L>;
  private readonly _own: ConfigClass<C> | undefined;
  private _given: { readonly value: O | ConfigRef<C> } | undefined;
  private _native: { readonly value: L } | undefined;
  private _hooks: HookSet<ScannerHook> | undefined;
  private _isUsed = false;
  private _isOptional = false;
  private _leyyo: ScannerSetupLeyyo<D> | undefined;

  /**
   * Takes the name given to `create`, how the connection is made and the driver's own config class
   * (none for a driver without one).
   */
  constructor(
    name: string | undefined,
    create: ScannerFactory<D, O, C, L>,
    own: ConfigClass<C> | undefined,
  ) {
    this._name = name ?? SCANNER_DEFAULT_NAME;
    this._create = create;
    this._own = own;
    attachGuard.check({
      kind: 'scanner connection',
      name: this._name,
      owner: '@leyyo/scanner',
      skipCreator: true,
    });
    scanners.$leyyo.track(this);
  }

  /**
   * The settings of the connection: its options (`{ host, port }`), or its config, read
   * at bootstrap from the environment and the config files: the FQN token (`SCANNER_CLAMAV_CONFIG`),
   * the config class, or an arrow returning it. A connection named other than `main` reads
   * `<PREFIX>_<NAME>_*` (`SCANNER_CLAMAV_UPLOADS_HOST`).
   * @throws {DeveloperError} `leyyo.core.setup.repeated-option`, `leyyo.core.setup.attached`.
   */
  configure(value: O | ConfigRef<C>): this {
    this._assertOpen();
    this._assertOnce(this._given, 'configure');
    this._given = { value };
    return this;
  }

  /**
   * The library's own options, which no environment variable carries (socket options,
   * timeouts of the client). Leyyo's own settings win over them; the driver says which.
   * @throws {DeveloperError} `leyyo.core.setup.repeated-option`, `leyyo.core.setup.attached`.
   */
  native(options: L): this {
    this._assertOpen();
    this._assertOnce(this._native, 'native');
    this._native = { value: options };
    return this;
  }

  /**
   * Makes the connection optional: the application starts without it. When it cannot open, it is
   * logged once as down and tried again in the background; its operations fail at once with
   * `ScannerUnavailableError` until it is back. Every connection is required otherwise.
   * @throws {DeveloperError} `leyyo.core.setup.repeated-option`, `leyyo.core.setup.attached`.
   */
  optional(): this {
    this._assertOpen();
    this._assertOnce(this._isOptional ? true : undefined, 'optional');
    this._isOptional = true;
    connections.markOptional('scanner', this._name);
    return this;
  }

  /**
   * Attaches a hook of this connection only (`docs/hooks.md` of leyyo/common-mono, section 1.1):
   * a `ScannerHook`, or a transport whose `send` takes `scanner.opened` and `scanner.closed`. The only setup
   * method that may be called several times; each call adds a hook. A connection with hooks of its
   * own sends its events only to them, not to the defaults (`sourceHooks.hook` of `@leyyo/core`,
   * `scanners.hook`), unless a default was attached with `override`. Only the application attaches.
   * @throws {DeveloperError} `leyyo.core.setup.attached`, `leyyo.core.pool.attach-in-construction`,
   * `leyyo.core.pool.attach-from-package`.
   */
  hook(value: ScannerHook | HookTransport, options?: TransportHookOptions): this {
    this._assertOpen();
    const hooks = this._hooks ?? new HookSet<ScannerHook>('scanner', '@leyyo/scanner');
    hooks.add(value, options);
    this._hooks = hooks;
    return this;
  }

  /**
   * Creates the connection and adds it to the pool; it opens at bootstrap.
   * @throws {DeveloperError} `leyyo.core.pool.attach-in-construction`,
   * `leyyo.core.pool.attach-from-package` (`attachGuard`), `leyyo.scanner.missing-options` without
   * `.configure(...)`, `leyyo.core.config.no-config`, `leyyo.core.setup.attached`,
   * `leyyo.scanner.duplicate-name` and the checks of the connection.
   */
  attach(): D {
    this._assertOpen();
    attachGuard.check({
      kind: 'scanner connection',
      name: this._name,
      owner: '@leyyo/scanner',
    });
    const connection = this._build();
    scanners.$leyyo.add(this, connection);
    return connection;
  }

  /**
   * The view of the setup for the packages of leyyo.
   * @internal
   */
  get $leyyo(): ScannerSetupLeyyo<D> {
    this._leyyo ??= {
      build: () => {
        this._assertOpen();
        const connection = this._build();
        scanners.$leyyo.untrack(this);
        return connection;
      },
    };
    return this._leyyo;
  }

  /** Creates the connection from what the setup was given. */
  private _build(): D {
    if (this._given === undefined) {
      throw new DeveloperError(
        'leyyo.scanner.missing-options',
        'A scanner setup needs .configure(...) before .attach()',
        {
          name: this._name,
          method: 'configure',
          hint: 'A connection is built from its options or from its config section; the setup has neither.',
          fix: 'Call .configure({ ... }) (options) or .configure(ScannerClamavConfig) (a config section) before .attach().',
        },
      );
    }
    const settings = sourceSettings.of(
      this._given.value,
      this._own,
      { area: 'scanner', name: this._name },
      SCANNER_DEFAULT_NAME,
    );
    // Used only once built: a build that fails leaves the setup open, so the start reports
    // the real error, not `leyyo.core.setup.attached`.
    this._isUsed = true;
    return this._create(settings, this._name, this._native?.value, this._hooks);
  }

  private _assertOnce(value: unknown, method: string): void {
    setupChecks.once(value, method, {
      area: 'scanner',
      name: this._name,
      className: this._className,
    });
  }

  /**
   * The driver class this setup builds, for the examples of its errors: from its config class
   * (`ScannerClamavConfig` -> `ScannerClamav`); a driver without one (`ScannerMemory`) gets a
   * placeholder, never the name of another driver.
   */
  private get _className(): string {
    return setupChecks.classOf(this._own, 'Scanner<Driver>');
  }

  private _assertOpen(): void {
    setupChecks.open(this._isUsed, {
      area: 'scanner',
      name: this._name,
      className: this._className,
    });
  }
}
