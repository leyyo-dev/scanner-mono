import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { Field, parseInput, ValidationError, type HookSet } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import {
  IsVirusFree,
  ScannerBase,
  ScannerSetup,
  scanners,
  ScannerSystemError,
  type ScanFinding,
  type ScanObject,
  type ScannerErrorClass,
  type ScannerHook,
  type ScannerOptions,
  type ScannerSettings,
} from '@leyyo/scanner';
import { EICAR, EICAR_THREAT, ScannerMemory } from '@leyyo/scanner/testing';
import { FakeScanner } from './fake.ts';

/** A driver of a scanning service: it only gives the verdicts of stored objects. */
class ObjectOnlySetup extends ScannerSetup<ObjectOnlyScanner, ScannerOptions> {}
class ObjectOnlyScanner extends ScannerBase<object> {
  static create(name?: string): ObjectOnlySetup {
    return new ObjectOnlySetup(name, (s, n, _l, h) => new ObjectOnlyScanner(n, s, h), undefined);
  }
  protected constructor(
    name: string,
    settings: ScannerSettings<ScannerOptions, ScannerOptions>,
    hooks: HookSet<ScannerHook> | undefined,
  ) {
    super('object-only', name, settings, undefined, hooks);
  }
  protected open(): Promise<object> {
    return Promise.resolve({});
  }
  protected shut(): Promise<void> {
    return Promise.resolve();
  }
  protected check(): Promise<void> {
    return Promise.resolve();
  }
  protected override inspectObject(): Promise<ScanFinding> {
    return Promise.resolve({ verdict: 'clean', threats: [] });
  }
  protected errorClassOf(): ScannerErrorClass | undefined {
    return undefined;
  }
}

/** A content driver that breaks the contract: it answers `pending` to a scan of content. */
class PendingContentSetup extends ScannerSetup<PendingContentScanner, ScannerOptions> {}
class PendingContentScanner extends ScannerBase<object> {
  static create(name?: string): PendingContentSetup {
    return new PendingContentSetup(
      name,
      (s, n, _l, h) => new PendingContentScanner(n, s, h),
      undefined,
    );
  }
  protected constructor(
    name: string,
    settings: ScannerSettings<ScannerOptions, ScannerOptions>,
    hooks: HookSet<ScannerHook> | undefined,
  ) {
    super('pending', name, settings, undefined, hooks);
  }
  protected open(): Promise<object> {
    return Promise.resolve({});
  }
  protected shut(): Promise<void> {
    return Promise.resolve();
  }
  protected check(): Promise<void> {
    return Promise.resolve();
  }
  protected override inspect(): Promise<ScanFinding> {
    return Promise.resolve({ verdict: 'pending', threats: [] });
  }
  protected errorClassOf(): ScannerErrorClass | undefined {
    return undefined;
  }
}

const AVATAR: ScanObject = { bucket: 'uploads', key: 'avatars/42.png' };
const bytes = (text: string): Uint8Array => Buffer.from(text, 'latin1');

/** An open memory scanner of the name. */
async function memory(name?: string): Promise<ScannerMemory> {
  const scanner = ScannerMemory.create(name).configure({}).attach();
  await scanner.connect();
  return scanner;
}

class Upload {
  @Field('unknown')
  @IsVirusFree()
  scan: unknown;
}

afterEach(() => {
  scanners.$testReset();
});

describe('scanObject', () => {
  test('[scanner-t46] an object the scanner has not seen is pending, and pending is never clean', async () => {
    const scanner = await memory();
    const result = await scanner.scanObject(AVATAR);
    assert.deepEqual(result, { verdict: 'pending', threats: [], engines: ['main'] });
    assert.throws(
      () => parseInput({ scan: result }, Upload),
      (e: unknown) =>
        e instanceof ValidationError &&
        e.items[0]?.message === 'Is still being scanned for viruses',
    );
  });

  test('[scanner-t47] with waitMs it looks again until the scan ends', async () => {
    const scanner = await memory();
    scanner.putObject(AVATAR, bytes(EICAR), { isPending: true });
    setTimeout(() => {
      scanner.finishObject(AVATAR);
    }, 40);
    const result = await scanner.scanObject(AVATAR, { waitMs: 2000, pollMs: 10 });
    assert.deepEqual(result, { verdict: 'infected', threats: [EICAR_THREAT], engines: ['main'] });
    assert.ok(scanner.native.scans >= 2);
  });

  test('[scanner-t48] when the time is up it answers pending; without waitMs it looks once', async () => {
    const scanner = await memory();
    scanner.putObject(AVATAR, bytes('fine'), { isPending: true });
    const started = Date.now();
    assert.equal((await scanner.scanObject(AVATAR, { waitMs: 60, pollMs: 10 })).verdict, 'pending');
    assert.ok(Date.now() - started >= 50);
    const before = scanner.native.scans;
    await scanner.scanObject(AVATAR);
    assert.equal(scanner.native.scans, before + 1);
  });

  test('[scanner-t49] versions are objects of their own', async () => {
    const scanner = await memory();
    scanner.putObject({ ...AVATAR, version: 'v1' }, bytes('fine'));
    scanner.putObject({ ...AVATAR, version: 'v2' }, bytes(EICAR));
    assert.equal((await scanner.scanObject({ ...AVATAR, version: 'v1' })).verdict, 'clean');
    assert.equal((await scanner.scanObject({ ...AVATAR, version: 'v2' })).verdict, 'infected');
    assert.equal((await scanner.scanObject(AVATAR)).verdict, 'pending');
  });

  test('[scanner-t50] a driver tells what it supports; an unsupported call is a developer error', async () => {
    const content = FakeScanner.create('content').configure({}).attach();
    const objects = ObjectOnlyScanner.create('objects').configure({}).attach();
    await Promise.all([content.connect(), objects.connect()]);
    assert.deepEqual([content.canScan, content.canScanObject], [true, false]);
    assert.deepEqual([objects.canScan, objects.canScanObject], [false, true]);
    assert.equal(
      await testTool.rejectionCodeOf(content.scanObject(AVATAR)),
      'leyyo.scanner.unsupported',
    );
    assert.equal(
      await testTool.rejectionCodeOf(objects.scan(bytes('x'))),
      'leyyo.scanner.unsupported',
    );
  });

  test('[scanner-t51] the pool picks the connections that support the operation', async () => {
    const objects = ObjectOnlyScanner.create('objects').configure({}).attach();
    await objects.connect();
    assert.equal(
      await testTool.rejectionCodeOf(scanners.scan(bytes('x'))),
      'leyyo.scanner.none-for-content',
    );
    const content = await memory('content');
    // memory scans content and objects; the object-only one adds its verdict to objects only
    assert.deepEqual((await scanners.scan(bytes('x'))).engines, ['content']);
    assert.deepEqual((await scanners.scanObject(AVATAR)).engines, ['objects', 'content']);
    scanners.$testReset();
    const fake = FakeScanner.create('fake').configure({}).attach();
    await fake.connect();
    assert.equal(
      await testTool.rejectionCodeOf(scanners.scanObject(AVATAR)),
      'leyyo.scanner.none-for-objects',
    );
    assert.equal(content.canScan, true);
  });

  test('[scanner-t52] the pool merges: infected over pending over clean', async () => {
    const first = await memory('first');
    const second = await memory('second');
    first.putObject(AVATAR, bytes('fine'));
    // second has not seen it: pending
    assert.equal((await scanners.scanObject(AVATAR)).verdict, 'pending');
    second.putObject(AVATAR, bytes('fine'));
    assert.equal((await scanners.scanObject(AVATAR)).verdict, 'clean');
    first.putObject(AVATAR, bytes(EICAR));
    second.putObject(AVATAR, bytes('fine'), { isPending: true });
    const merged = await scanners.scanObject(AVATAR);
    assert.deepEqual(merged, {
      verdict: 'infected',
      threats: [EICAR_THREAT],
      engines: ['first', 'second'],
    });
  });

  test('[scanner-t53] a wrong object or a wrong wait is a developer error', async () => {
    const scanner = await memory();
    const wrong: unknown[] = [
      {},
      { bucket: 'b' },
      { bucket: '', key: 'k' },
      { bucket: 'b', key: 'k', version: '' },
      null,
    ];
    for (const object of wrong) {
      assert.equal(
        await testTool.rejectionCodeOf(scanner.scanObject(object as ScanObject)),
        'leyyo.scanner.invalid-object',
      );
    }
    for (const options of [{ waitMs: -1 }, { pollMs: Number.NaN }]) {
      assert.equal(
        await testTool.rejectionCodeOf(scanner.scanObject(AVATAR, options)),
        'leyyo.scanner.invalid-wait',
      );
    }
  });

  test('[scanner-t54] a scan of content never answers pending: it is a system error (fail closed)', async () => {
    const scanner = PendingContentScanner.create().configure({}).attach();
    await scanner.connect();
    await assert.rejects(scanner.scan(bytes('x')), ScannerSystemError);
  });
});
