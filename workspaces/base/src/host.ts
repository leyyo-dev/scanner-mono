import {
  connections,
  healthChecks,
  Injectable,
  logger,
  type Connection,
  OnBootstrap,
  OnShutdown,
} from '@leyyo/core';
import { ScannerUnavailableError } from './scanner-unavailable.error.ts';
import { scanners } from './pool.ts';

// The pool with the methods the package uses itself.

const log = logger.named('leyyo.scanner.ScannerHost');

/**
 * Puts the scanner connections into the lifecycle: they open at bootstrap and close at shutdown.
 * Every connection gets a non-critical health check, `scanner-<name>`, in `healthChecks` of
 * `@leyyo/core`, and `scannerMetrics` measures the scans through `metricFactory`; both report
 * once the application plugs in its infra package. Joins the application when the package is
 * imported; never call it yourself.
 */
@Injectable()
export class ScannerHost {
  /**
   * Attaches the setups left without `.attach()`, then opens every connection; a required one that
   * fails stops the start, an optional one (`.optional()`) is tried again in the background.
   */
  @OnBootstrap()
  async connect(): Promise<void> {
    scanners.$leyyo.verify();
    await Promise.all(
      scanners.list().map((d) =>
        connections.open({
          area: 'scanner',
          name: d.name,
          open: () => d.connect(),
          probe: () => connections.probe(d),
          unavailable: () => new ScannerUnavailableError({ connection: d.name, op: 'down' }),
        }),
      ),
    );
    this._registerChecks();
  }

  /**
   * Closes every connection; one that fails to close is logged as a warning and does not keep the
   * others open.
   */
  @OnShutdown()
  async close(): Promise<void> {
    connections.stop('scanner');
    await Promise.all(
      scanners.list().map(async (d) => {
        try {
          await d.close();
        } catch (e) {
          log.warn('A scanner connection failed to close', e, { connection: d.name });
        }
      }),
    );
  }

  /** A check per connection in `healthChecks` of `@leyyo/core`, once per process. */
  private _registerChecks(): void {
    for (const connection of scanners.list()) {
      const name = `scanner-${connection.name}`;
      if (!healthChecks.has(name)) {
        healthChecks.register({
          name,
          critical: false,
          ...this._connectionOf(connection.name),
          check: () => connection.ping(),
        });
      }
    }
  }

  /** The state of a connection for its health check, once it was opened. */
  private _connectionOf(name: string): { connection?: Connection } {
    const connection = connections.find('scanner', name);
    return connection === undefined ? {} : { connection };
  }
}
