import { metricFactory, testResets, type MetricCounter, type MetricHistogram } from '@leyyo/core';
import type { ScanVerdict } from './scan-verdict.ts';

/** How a scan ended: its verdict, or `error` when it gave none. */
export type ScanOutcome = ScanVerdict | 'error';

/**
 * The Prometheus metrics of the scanners, created through `metricFactory` of `@leyyo/core` at
 * their first use: `scanner_scans_total{connection, result}` and
 * `scanner_scan_duration_seconds{connection}`. Nothing is measured until the application plugs a
 * metrics package into the core. Labels never hold a threat name, a file name or the content.
 */
export interface ScannerMetrics {
  /** Counts a scan of a connection by how it ended and records how long it took. */
  measured(connection: string, result: ScanOutcome, seconds: number): void;
  /** Only for tests: forgets the metrics; they are created again at their first use. */
  $testReset(): void;
}

/** The metrics, once created. */
interface ScannerMetricSet {
  readonly scans: MetricCounter;
  readonly duration: MetricHistogram;
}

class ScannerMetricsImpl implements ScannerMetrics {
  private _metrics: ScannerMetricSet | undefined;

  measured(connection: string, result: ScanOutcome, seconds: number): void {
    const metrics = this._create();
    metrics.scans.inc({ connection, result });
    metrics.duration.observe({ connection }, seconds);
  }

  $testReset(): void {
    this._metrics = undefined;
  }

  /** Creates the metrics in `metricFactory` once. */
  private _create(): ScannerMetricSet {
    this._metrics ??= {
      scans: metricFactory.createCounter({
        name: 'scanner_scans_total',
        help: 'Scans of a scanner connection, by how they ended (clean, infected, pending, error)',
        labelNames: ['connection', 'result'],
      }),
      duration: metricFactory.createHistogram({
        name: 'scanner_scan_duration_seconds',
        help: 'How long a scan of a scanner connection took',
        labelNames: ['connection'],
      }),
    };
    return this._metrics;
  }
}

/** The metrics of the scanners of the process. */
export const scannerMetrics: ScannerMetrics = new ScannerMetricsImpl();

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.scanner.metrics', () => {
  scannerMetrics.$testReset();
});
