import { connections } from '@leyyo/core';
import {
  InjectScanner,
  ScannerHost,
  scannerMetrics,
  scanners,
  ScannerUnavailableError,
} from '@leyyo/scanner';
import { dataSourceContractSuite } from '@leyyo/test/vitest';
import { strict as assert } from 'node:assert';
import { FakeScanner, fakeLibraryError } from './fake.ts';

/** The connection of the suite as the fake driver it is. */
function fakeOf(connection: unknown): FakeScanner {
  assert.ok(connection instanceof FakeScanner);
  return connection;
}

// The contract of a data source area (the leyyo `dsr` rule), through the fake driver.
dataSourceContractSuite(9, {
  area: 'scanner',
  tech: 'fake',
  pool: scanners,
  // The contract opens every connection at bootstrap: eager; `lazy` tests the open on the first
  // scan (dsr.3.8), lazy.test.ts what is the area's own.
  setup: (name) => FakeScanner.create(name).configure({ eager: true }),
  bare: (name) => FakeScanner.create(name),
  host: () => new ScannerHost(),
  operate: (connection) => fakeOf(connection).scan(new Uint8Array([1, 2, 3])),
  unavailable: ScannerUnavailableError,
  failOpen: (connection, isFailing) => {
    fakeOf(connection).failOpen = isFailing
      ? fakeLibraryError('unavailable', 'refused')
      : undefined;
  },
  drop: (connection, isDropped) => {
    fakeOf(connection).isDropped = isDropped;
  },
  inject: (name) => InjectScanner(name),
  // Health checks and metrics through the core contracts, read from testTool.infra().
  infra: true,
  lazy: {
    setup: (name) => FakeScanner.create(name).configure({}),
    native: (connection) => connection.native,
    hold: (connection) => {
      let release = (): void => undefined;
      fakeOf(connection).openGate = new Promise((resolve) => {
        release = resolve;
      });
      return () => {
        release();
      };
    },
  },
  reset: () => {
    connections.$testReset();
    // Forgets the metrics; they are created again at their first use.
    scannerMetrics.$testReset();
  },
});
