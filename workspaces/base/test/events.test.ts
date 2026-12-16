import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, connections } from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { scanners, ScannerSystemError, type ObjectVerdict } from '@leyyo/scanner';
import {
  SCANNER_MEMORY_EVENT,
  ScannerMemory,
  type ScannerMemoryEvent,
} from '@leyyo/scanner/testing';
import { FakeScanner } from './fake.ts';

afterEach(() => {
  connections.$testReset();
  scanners.$testReset();
  config.$testReset();
});

/** A verdict event of the memory scanner. */
const eventOf = (fields: Partial<ScannerMemoryEvent> = {}): ScannerMemoryEvent => ({
  type: SCANNER_MEMORY_EVENT,
  bucket: 'uploads',
  key: 'avatars/42.png',
  verdict: 'clean',
  ...fields,
});

describe('verdictOf', () => {
  test('[scanner-t86] a verdict event gives the object and the result with its threat names; a JSON string too; another event is undefined', () => {
    const memory = ScannerMemory.create().configure({}).attach();
    assert.equal(memory.canReadEvents, true);
    testMatch.same(memory.verdictOf(eventOf()), {
      object: { bucket: 'uploads', key: 'avatars/42.png' },
      engine: 'main',
      result: { verdict: 'clean', threats: [], engines: ['main'] },
    });
    const infected = eventOf({ verdict: 'infected', threats: ['Eicar', 'Eicar'], version: 'v2' });
    testMatch.same(memory.verdictOf(JSON.stringify(infected)), {
      object: { bucket: 'uploads', key: 'avatars/42.png', version: 'v2' },
      engine: 'main',
      result: { verdict: 'infected', threats: ['Eicar'], engines: ['main'] },
    });
    for (const other of [{ type: 'other' }, 'not json', 42, null, undefined, '"text"']) {
      assert.equal(memory.verdictOf(other), undefined, JSON.stringify(other));
    }
  });

  test('[scanner-t87] a scan that ended without a verdict is a verdict with a ScannerSystemError, not a throw, and never clean', () => {
    const memory = ScannerMemory.create().configure({}).attach();
    const verdict = memory.verdictOf(eventOf({ verdict: undefined, failure: 'UNSUPPORTED' }));
    assert.equal(verdict?.result, undefined);
    assert.ok(verdict?.error instanceof ScannerSystemError);
    testMatch.same(verdict.error.params, {
      connection: 'main',
      driver: 'memory',
      op: 'event',
      reason: 'UNSUPPORTED',
    });
  });

  test('[scanner-t88] a malformed event of the service, an array and a driver without events are developer errors', () => {
    const memory = ScannerMemory.create().configure({}).attach();
    const noKey = { type: SCANNER_MEMORY_EVENT, bucket: 'uploads', verdict: 'clean' };
    assert.equal(
      testTool.codeOf(() => memory.verdictOf(noKey)),
      'leyyo.scanner.invalid-event',
    );
    const noVerdict = { type: SCANNER_MEMORY_EVENT, bucket: 'uploads', key: 'a' };
    assert.equal(
      testTool.codeOf(() => memory.verdictOf(noVerdict)),
      'leyyo.scanner.invalid-event',
    );
    const empty = eventOf({ key: '' });
    assert.equal(
      testTool.codeOf(() => memory.verdictOf(empty)),
      'leyyo.scanner.invalid-event',
    );
    assert.equal(
      testTool.codeOf(() => memory.verdictOf([eventOf()])),
      'leyyo.scanner.event-array',
    );
    assert.equal(
      testTool.codeOf(() => memory.verdictOf(JSON.stringify([eventOf()]))),
      'leyyo.scanner.event-array',
    );
    const fake = FakeScanner.create('fake').configure({}).attach();
    assert.equal(fake.canReadEvents, false);
    assert.equal(
      testTool.codeOf(() => fake.verdictOf(eventOf())),
      'leyyo.scanner.unsupported',
    );
  });
});

describe('scanners.receive', () => {
  test('[scanner-t89] the first connection that knows the event gives the verdict; an unknown event is undefined and calls no listener', async () => {
    FakeScanner.create('fake').configure({}).attach();
    ScannerMemory.create('first').configure({}).attach();
    ScannerMemory.create('second').configure({}).attach();
    const heard: ObjectVerdict[] = [];
    scanners.onVerdict((v) => {
      heard.push(v);
    });
    const verdict = await scanners.receive(JSON.stringify(eventOf({ verdict: 'infected' })));
    assert.equal(verdict?.engine, 'first');
    assert.equal(verdict.result?.verdict, 'infected');
    assert.deepEqual(heard, [verdict]);
    assert.equal(await scanners.receive({ type: 'other' }), undefined);
    assert.equal(heard.length, 1);
  });

  test('[scanner-t90] every listener is awaited in the order it was added; an unsubscribed one is not called', async () => {
    ScannerMemory.create().configure({}).attach();
    const calls: string[] = [];
    scanners.onVerdict(async (v) => {
      await testTool.settle(5);
      calls.push(`slow:${v.object.key}`);
    });
    const off = scanners.onVerdict(() => {
      calls.push('removed');
    });
    scanners.onVerdict((v) => {
      calls.push(`fast:${v.object.key}`);
    });
    off();
    off();
    await scanners.receive(eventOf());
    assert.deepEqual(calls, ['slow:avatars/42.png', 'fast:avatars/42.png']);
  });

  test('[scanner-t91] a listener that fails makes receive reject with its error, so the transport delivers the event again', async () => {
    ScannerMemory.create().configure({}).attach();
    const failure = new Error('store down');
    scanners.onVerdict(() => {
      throw failure;
    });
    assert.equal(await testTool.rejectionOf(scanners.receive(eventOf())), failure);
    scanners.$testReset();
    ScannerMemory.create().configure({}).attach();
    assert.equal((await scanners.receive(eventOf()))?.result?.verdict, 'clean');
  });

  test('[scanner-t92] without a connection that reads events receive is none-for-events; without any connection none-attached', async () => {
    assert.equal(
      await testTool.rejectionCodeOf(() => scanners.receive(eventOf())),
      'leyyo.scanner.none-attached',
    );
    FakeScanner.create().configure({}).attach();
    assert.equal(
      await testTool.rejectionCodeOf(() => scanners.receive(eventOf())),
      'leyyo.scanner.none-for-events',
    );
  });
});
