import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, connections, logger, testResets } from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { ScannerHost, ScannerUnavailableError, scanners } from '@leyyo/scanner';
import { ScannerMemory } from '@leyyo/scanner/testing';
import { FakeScanner, fakeLibraryError } from './fake.ts';

afterEach(async () => {
  connections.$testReset();
  scanners.$testReset();
  config.$testReset();
  // Unplugs the recorder of the core contracts (healthChecks, metricFactory, drainNeeds).
  await testResets.$testRun();
});

const bytes = new Uint8Array([1, 2, 3]);

describe('a scanner connection opened on its first scan', () => {
  test('[scanner-t108] a connection that is not eager stays idle at start; nothing is opened', async () => {
    config.load({ sources: [testTool.source()] });
    const scanner = FakeScanner.create('uploads').configure({}).attach();
    assert.equal(scanner.$leyyo.isEager(), false);
    const host = new ScannerHost();
    await host.connect();
    const connection = connections.find('scanner', 'uploads');
    assert.equal(connection?.direction, 'outbound');
    assert.equal(connection.isEager, false);
    assert.equal(connection.isIdle, true);
    assert.equal(scanner.isConnected, false);
    assert.equal(scanner.openedClients.length, 0);
    await host.close();
  });

  test('[scanner-t109] concurrent first scans share one open', async () => {
    config.load({ sources: [testTool.source()] });
    const scanner = FakeScanner.create('uploads').configure({}).attach();
    const host = new ScannerHost();
    await host.connect();
    let release: () => void = () => undefined;
    scanner.openGate = new Promise((resolve) => {
      release = resolve;
    });
    const scans = Promise.all([scanner.scan(bytes), scanner.scan(bytes), scanner.scan(bytes)]);
    release();
    const results = await scans;
    assert.deepEqual(
      results.map((r) => r.verdict),
      ['clean', 'clean', 'clean'],
    );
    assert.equal(scanner.openedClients.length, 1);
    assert.equal(connections.find('scanner', 'uploads')?.isIdle, false);
    await scanner.scan(bytes);
    assert.equal(scanner.openedClients.length, 1);
    await host.close();
  });

  test('[scanner-t110] a first open that fails fails the scan; the next scan tries again', async () => {
    config.load({ sources: [testTool.source()] });
    const scanner = FakeScanner.create('uploads').configure({}).attach();
    const host = new ScannerHost();
    // The scanner is down: the start no longer fails, the first scan does (it never answers clean).
    scanner.failOpen = fakeLibraryError('unavailable', 'refused');
    await host.connect();
    const error = await testTool.rejectionOf(scanner.scan(bytes));
    assert.ok(error instanceof ScannerUnavailableError);
    testMatch.like(error.params, { connection: 'uploads', op: 'connect' });
    assert.equal(scanner.isConnected, false);
    scanner.failOpen = undefined;
    assert.equal((await scanner.scan(bytes)).verdict, 'clean');
    assert.equal(scanner.isConnected, true);
    assert.equal(scanner.openedClients.length, 1);
    await host.close();
  });

  test('[scanner-t111] eager: true, SCANNER_EAGER and the memory scanner open at start; SCANNER_EAGER wins', async () => {
    config.load({ sources: [testTool.source()] });
    const eager = FakeScanner.create('eager').configure({ eager: true }).attach();
    const lazy = FakeScanner.create('lazy').configure({}).attach();
    const memory = ScannerMemory.create('memory').configure({}).attach();
    const held = ScannerMemory.create('held').configure({ eager: false }).attach();
    const host = new ScannerHost();
    await host.connect();
    assert.equal(eager.isConnected, true);
    assert.equal(connections.find('scanner', 'eager')?.isEager, true);
    assert.equal(lazy.isConnected, false);
    assert.equal(memory.isConnected, true);
    assert.equal(held.isConnected, false);
    await host.close();
    connections.$testReset();
    scanners.$testReset();
    config.$testReset();
    // An eager connection that cannot open stops the start, as every connection did before.
    const broken = FakeScanner.create('broken').configure({ eager: true }).attach();
    broken.failOpen = fakeLibraryError('unavailable', 'refused');
    // Tried once: a start retries a required connection (CONNECTIONS_START_TRIES of the core).
    config.load({ sources: [testTool.source({ CONNECTIONS_START_TRIES: '1' })] });
    await assert.rejects(new ScannerHost().connect(), ScannerUnavailableError);
    connections.$testReset();
    scanners.$testReset();
    config.$testReset();
    config.load({ sources: [testTool.source({ SCANNER_EAGER: 'true' })] });
    const forced = FakeScanner.create('forced').configure({ eager: false }).attach();
    assert.equal(forced.$leyyo.isEager(), true);
    const again = new ScannerHost();
    await again.connect();
    assert.equal(forced.isConnected, true);
    await again.close();
    connections.$testReset();
    scanners.$testReset();
    config.$testReset();
    config.load({ sources: [testTool.source({ SCANNER_EAGER: 'false' })] });
    const off = FakeScanner.create('off').configure({ eager: true }).attach();
    const third = new ScannerHost();
    await third.connect();
    assert.equal(off.isConnected, false);
    await third.close();
  });

  test('[scanner-t112] the health check of an optional connection answers UP (idle) before the first scan, and asks the scanner after it; a required one is opened by its check', async () => {
    config.load({ sources: [testTool.source()] });
    const infra = testTool.infra();
    const scanner = FakeScanner.create('uploads').configure({}).optional().attach();
    const needed = FakeScanner.create('needed').configure({}).attach();
    const host = new ScannerHost();
    await host.connect();
    const check = infra.checks.get('scanner-uploads');
    assert.ok(check !== undefined);
    assert.equal(check.connection, connections.find('scanner', 'uploads'));
    testMatch.same(await check.check(new AbortController().signal), {
      status: 'UP',
      details: { connection: 'idle' },
    });
    // Readiness never opened it.
    assert.equal(scanner.isConnected, false);
    await scanner.scan(bytes);
    await check.check(new AbortController().signal);
    assert.ok(scanner.native.calls.includes('check'));
    // A required connection left idle is opened by its check, so a scanner that is down reads DOWN
    // before the first scan.
    assert.equal(needed.openedClients.length, 0);
    await infra.checks.get('scanner-needed')?.check(new AbortController().signal);
    assert.equal(needed.openedClients.length, 1);
    assert.equal(needed.isConnected, true);
    scanner.isDropped = true;
    await assert.rejects(
      Promise.resolve(check.check(new AbortController().signal)),
      ScannerUnavailableError,
    );
    await host.close();
  });

  test('[scanner-t113] the stop closes what opened, leaves an idle connection unopened, and no scan opens it after', async () => {
    config.load({ sources: [testTool.source()] });
    const used = FakeScanner.create('used').configure({}).attach();
    const idle = FakeScanner.create('idle').configure({}).attach();
    const host = new ScannerHost();
    await host.connect();
    await used.scan(bytes);
    const client = used.native;
    await host.close();
    assert.ok(client.calls.includes('shut'));
    assert.equal(used.isConnected, false);
    assert.equal(idle.isConnected, false);
    assert.equal(idle.openedClients.length, 0);
    // The area stopped: its connections never open again.
    await assert.rejects(idle.scan(bytes), ScannerUnavailableError);
    assert.equal(idle.openedClients.length, 0);
  });

  test('[scanner-t122] the start logs a connection left for its first use once per connection, and its first open once', async () => {
    const lines = logger.$testCapture();
    try {
      config.load({ sources: [testTool.source()] });
      const uploads = FakeScanner.create('uploads').configure({}).attach();
      const avatars = FakeScanner.create('avatars').configure({}).attach();
      const host = new ScannerHost();
      await host.connect();
      const left = lines.filter((l) => l.message === 'connection left for its first use');
      testMatch.same(
        left.map((l) => l.fields?.['connection']),
        ['uploads', 'avatars'],
      );
      await Promise.all([uploads.scan(bytes), uploads.scan(bytes)]);
      await uploads.scan(bytes);
      await avatars.scan(bytes);
      const opened = lines.filter((l) => l.message === 'connection opened on its first use');
      testMatch.same(
        opened.map((l) => l.fields?.['connection']),
        ['uploads', 'avatars'],
      );
      await host.close();
    } finally {
      logger.$testReset();
    }
  });
});
