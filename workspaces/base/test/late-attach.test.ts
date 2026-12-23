import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  type BaseError,
  config,
  connections,
  Injectable,
  OnBootstrap,
  OnReady,
  testResets,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { ScannerHost, ScannerUnavailableError, scanners } from '@leyyo/scanner';
import { FakeScanner } from './fake.ts';

afterEach(async () => {
  connections.$testReset();
  scanners.$testReset();
  config.$testReset();
  await testResets.$testRun();
});

/** What the application's hooks of a test do; set by the test before the start. */
const steps: { bootstrap: () => Promise<void> | void; ready: () => Promise<void> | void } = {
  bootstrap: () => undefined,
  ready: () => undefined,
};

/** An application class whose bootstrap hook runs after `ScannerHost` took its list. */
@Injectable()
class AppSetup {
  @OnBootstrap({ after: [ScannerHost] })
  async attach(): Promise<void> {
    await steps.bootstrap();
  }

  @OnReady()
  async use(): Promise<void> {
    await steps.ready();
  }
}

function load(env: Record<string, string> = {}): void {
  config.load({ sources: [testTool.source(env, 'env')] });
}

describe('connections attached after the host took its list (record-39)', () => {
  test('[scanner-t126] a connection attached in a bootstrap hook after the host is opened when eager, known to connections and health-checked', async () => {
    const infra = testTool.infra();
    load();
    let eager: FakeScanner | undefined;
    let cold: FakeScanner | undefined;
    let wasOpenAtReady: boolean | undefined;
    steps.bootstrap = () => {
      eager = FakeScanner.create('late').configure({ eager: true }).attach();
      cold = FakeScanner.create('cold').configure({ eager: false }).attach();
    };
    steps.ready = () => {
      wasOpenAtReady = eager?.isConnected;
    };
    const lifecycle = testTool.lifecycle([ScannerHost, AppSetup]);
    await lifecycle.start();
    try {
      assert.equal(wasOpenAtReady, true);
      assert.ok(infra.checks.has('scanner-late'));
      assert.ok(infra.checks.has('scanner-cold'));
      // The one left for its first use is known, idle, and opens through its connection.
      assert.equal(cold?.isConnected, false);
      const connection = connections.find('scanner', 'cold');
      assert.equal(connection?.isIdle, true);
      await connection.ensureOpen();
      assert.equal(cold.isConnected, true);
    } finally {
      await lifecycle.stop();
    }
  });

  test('[scanner-t127] an eager connection attached in a bootstrap hook that cannot open fails the start in connectLate', async () => {
    load({ CONNECTIONS_START_TRIES: '1' });
    steps.bootstrap = () => {
      const late = FakeScanner.create('late').configure({ eager: true }).attach();
      late.failOpen = new ScannerUnavailableError({
        connection: 'late',
        driver: 'fake',
        op: 'connect',
      });
    };
    steps.ready = () => undefined;
    const lifecycle = testTool.lifecycle([ScannerHost, AppSetup]);
    const error = (await testTool.rejectionOf(lifecycle.start())) as BaseError;
    testMatch.like(error.params, { target: 'ScannerHost', member: 'connectLate' });
    assert.ok(error.$causes[0] instanceof ScannerUnavailableError, String(error.$causes[0]));
    assert.equal(lifecycle.state, 'failed');
  });

  test('[scanner-t128] the shutdown closes a connection attached late, and one attached after it is not opened', async () => {
    load();
    let late: FakeScanner | undefined;
    steps.bootstrap = () => {
      late = FakeScanner.create('late').configure({ eager: true }).attach();
    };
    steps.ready = () => undefined;
    const lifecycle = testTool.lifecycle([ScannerHost, AppSetup]);
    await lifecycle.start();
    // Attached while the application runs: opened at once when eager.
    const runtime = FakeScanner.create('runtime').configure({ eager: true }).attach();
    await testTool.until(() => runtime.isConnected);
    assert.equal(late?.isConnected, true);
    await lifecycle.stop();
    assert.equal(late.isConnected, false);
    assert.equal(runtime.isConnected, false);
    const after = FakeScanner.create('after').configure({ eager: true }).attach();
    await testTool.flush();
    assert.equal(after.isConnected, false);
    assert.equal(connections.find('scanner', 'after'), undefined);
  });
});
