import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, testResets } from '@leyyo/core';
import { testTool, type RecordingInfra } from '@leyyo/core/testing';
import { scannerMetrics, scanners } from '@leyyo/scanner';
import { FakeScanner, fakeLibraryError } from './fake.ts';

afterEach(async () => {
  scannerMetrics.$testReset();
  scanners.$testReset();
  config.$testReset();
  // Unplugs the recorder of the core contracts (healthChecks, metricFactory, drainNeeds).
  await testResets.$testRun();
});

/**
 * The measurements of the recorder as lines of the Prometheus text format, `name{labels} value`;
 * a histogram counts its observations as `name_count`.
 */
function render(infra: RecordingInfra): string {
  const values = new Map<string, number>();
  for (const metric of infra.metrics.values()) {
    const name = metric.kind === 'histogram' ? `${metric.spec.name}_count` : metric.spec.name;
    for (const call of metric.calls) {
      const text = Object.entries(call.labels)
        .map(([k, v]) => `${k}="${v}"`)
        .join(',');
      const key = `${name}{${text}}`;
      values.set(key, (values.get(key) ?? 0) + (call.op === 'observe' ? 1 : call.value));
    }
  }
  return [...values].map(([key, value]) => `${key} ${String(value)}`).join('\n');
}

describe('metrics', () => {
  test('[scanner-t16] scans are counted by verdict or error and timed, labelled by the connection only', async () => {
    config.load({ sources: [testTool.source()] });
    const infra = testTool.infra();
    const scanner = FakeScanner.create('main').configure({}).attach();
    await scanner.connect();
    await scanner.scan(new Uint8Array([1]));
    scanner.native.next = { verdict: 'infected', threats: ['Secret-Threat-Name'] };
    await scanner.scan(new Uint8Array([1]));
    scanner.native.next = fakeLibraryError('other');
    await assert.rejects(scanner.scan(new Uint8Array([1])));
    await scanner.ping();
    const text = render(infra);
    for (const result of ['clean', 'infected', 'error']) {
      assert.ok(text.includes(`scanner_scans_total{connection="main",result="${result}"} 1`), text);
    }
    assert.ok(text.includes('scanner_scan_duration_seconds_count{connection="main"} 3'), text);
    // Never a threat name or the content in a label (inf.4.3).
    assert.ok(!text.includes('Secret'));
    await scanner.close();
  });
});
