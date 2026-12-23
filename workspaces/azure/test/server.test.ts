import { afterAll, beforeAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testTool } from '@leyyo/core/testing';
import { scanners, ScannerSystemError, type ScanObject } from '@leyyo/scanner';
import { EICAR } from '@leyyo/scanner/testing';
import { scannerSuite } from '@leyyo/scanner-testing';
import { SCANNER_AZURE_RESULT_TAG, ScannerAzure } from '@leyyo/scanner-azure';
import { azure } from '@leyyo/scanner-azure/sdk';
import { vitestKit } from '@leyyo/test/vitest';

// The shared driver tests against a Blob service, run when SCANNER_AZURE_CONNECTION_STRING is set
// (ly-azurite of the leyyo catalog: its full connection string, BlobEndpoint
// http://127.0.0.1:40000/devstoreaccount1, and SCANNER_AZURE_CONTAINER); skipped
// otherwise (dsr.7.1). Azurite has no Defender: the tests write the blob and then its index tag
// themselves, as Defender would.
const env = testTool.envOf('SCANNER_AZURE');
const connectionString = env['connectionString'];
const container = env['container'] ?? 'leyyo-scanner-test';
const decoder = new TextDecoder();

describe.skipIf(connectionString === undefined)('Blob storage with the Defender tag', () => {
  // The connection string of Azurite names its fixed account; any other is an Azure account.
  vitestKit.useRealRun(
    connectionString?.includes('devstoreaccount1') === true
      ? {
          package: '@leyyo/scanner-azure',
          target:
            'Azurite, the Defender tag written by the test (mcr.microsoft.com/azure-storage/azurite, Blob)',
          kind: 'emulator',
        }
      : {
          package: '@leyyo/scanner-azure',
          target: 'Azure Blob Storage with Defender for Storage',
          kind: 'account',
        },
  );
  // Made in the first hook: a describe that is skipped still runs its body.
  let service: azure.BlobServiceClient;

  /** Writes the blob, then the Defender tag with `result` (none when missing). */
  const put = async (object: ScanObject, content: Uint8Array, result?: string): Promise<void> => {
    const blob = service.getContainerClient(object.bucket).getBlockBlobClient(object.key);
    await blob.upload(content, content.byteLength);
    if (result !== undefined) {
      await blob.setTags({
        [SCANNER_AZURE_RESULT_TAG]: result,
        'Malware Scanning scan time UTC': new Date().toISOString(),
      });
    }
  };

  const key = (name: string): string => `leyyo-scanner-azure/${String(process.pid)}/${name}`;

  // Before the suite's own hooks: the container exists when the suite opens the connection.
  beforeAll(async () => {
    service = azure.BlobServiceClient.fromConnectionString(connectionString ?? '');
    await service.getContainerClient(container).createIfNotExists();
  });

  afterAll(() => {
    scanners.$testReset();
  });

  const options = { container, connectionString: connectionString ?? '' };

  scannerSuite({
    attach: (name) => ScannerAzure.create(name).configure(options).attach(),
    content: false,
    objects: {
      bucket: container,
      put: (object, content) =>
        put(object, content, decoder.decode(content) === EICAR ? 'Malicious' : 'No threats found'),
    },
    timeoutMs: 30_000,
  });

  describe('verdicts the suite does not cover', () => {
    let scanner: ScannerAzure;

    beforeAll(async () => {
      scanner = ScannerAzure.create('verdicts').configure(options).attach();
      await scanner.connect();
    });

    afterAll(async () => {
      await scanner.close();
    });

    test('[scanner-t81] a blob without the tag stays pending until waitMs ends', async () => {
      const object = { bucket: container, key: key('untagged.txt') };
      await put(object, new TextEncoder().encode('not scanned yet'));
      const startedAt = Date.now();
      const result = await scanner.scanObject(object, { waitMs: 300, pollMs: 100 });
      assert.equal(result.verdict, 'pending');
      assert.ok(Date.now() - startedAt >= 250);
    });

    test('[scanner-t82] a scan that ended in an error (Error) is ScannerSystemError with the value as reason', async () => {
      const object = { bucket: container, key: key('error.txt') };
      await put(object, new TextEncoder().encode('error'), 'Error');
      const error = await testTool.rejectionOf(scanner.scanObject(object));
      assert.ok(error instanceof ScannerSystemError);
      assert.equal(error.params['reason'], 'Error');
    });

    test('[scanner-t83] a missing blob is ScannerSystemError object-not-found', async () => {
      const object = { bucket: container, key: key('never-written.txt') };
      const error = await testTool.rejectionOf(scanner.scanObject(object));
      assert.ok(error instanceof ScannerSystemError);
      assert.equal(error.params['reason'], 'object-not-found');
    });
  });
});
