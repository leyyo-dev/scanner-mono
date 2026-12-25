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

  test('[scanner-t113] the stop leaves an idle connection unopened, and no scan opens it after', async () => {
    config.load({ sources: [testTool.source()] });
    const idle = FakeScanner.create('idle').configure({}).attach();
    const host = new ScannerHost();
    await host.connect();
    await host.close();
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

describe('an aborted open', () => {
  test('[scanner-t131] an open its caller aborts fails at once, so the next connect opens again; the late client is closed', async () => {
    const db = FakeScanner.create('aborted').configure({}).attach();
    let release = (): void => undefined;
    db.openGate = new Promise((resolve) => {
      release = resolve;
    });
    const controller = new AbortController();
    const connecting = db.connect(controller.signal);
    // The open is on its way.
    await new Promise((resolve) => setTimeout(resolve, 1));
    controller.abort();
    await assert.rejects(connecting, ScannerUnavailableError);
    db.openGate = undefined;
    // Aborted before it begins: nothing is opened.
    await assert.rejects(db.connect(controller.signal), ScannerUnavailableError);
    assert.equal(db.openedClients.length, 0);
    await db.connect(new AbortController().signal);
    const live = db.native;
    release();
    await new Promise((resolve) => setTimeout(resolve, 5));
    assert.equal(db.native, live);
    testMatch.same(
      db.openedClients.map((c) => c.calls.includes('shut')),
      [false, true],
    );
    await db.close();
  });
});
