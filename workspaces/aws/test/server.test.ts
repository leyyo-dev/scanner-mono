import { afterAll, beforeAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testTool } from '@leyyo/core/testing';
import { scanners, ScannerSystemError, type ScanObject } from '@leyyo/scanner';
import { EICAR } from '@leyyo/scanner/testing';
import { scannerSuite } from '@leyyo/scanner-testing';
import { SCANNER_AWS_STATUS_TAG, ScannerAws } from '@leyyo/scanner-aws';
import { s3 } from '@leyyo/scanner-aws/sdk';
import { vitestKit } from '@leyyo/test/vitest';

// The shared driver tests against an S3 API, run when SCANNER_AWS_BUCKET is set (ly-minio of the
// leyyo catalog: SCANNER_AWS_ENDPOINT=http://localhost:39000 with its keys); skipped otherwise
// (dsr.7.1). MinIO has no GuardDuty: the tests write the object and then its tag themselves, as
// GuardDuty would. Against AWS itself, leave _ENDPOINT out.
const env = testTool.envOf('SCANNER_AWS');
const bucket = env['bucket'];
const decoder = new TextDecoder();

/** The options of the connections and the client of the tests. */
const options = {
  bucket: bucket ?? '',
  region: env['region'] ?? 'us-east-1',
  ...(env['endpoint'] === undefined ? {} : { endpoint: env['endpoint'], forcePathStyle: true }),
  ...(env['accessKeyId'] === undefined
    ? {}
    : { accessKeyId: env['accessKeyId'], secretAccessKey: env['secretAccessKey'] ?? '' }),
};

describe.skipIf(bucket === undefined)('S3 with the GuardDuty tag', () => {
  // An endpoint is the local stand-in (ly-minio); without one it is AWS itself.
  vitestKit.useRealRun(
    options.endpoint === undefined
      ? {
          package: '@leyyo/scanner-aws',
          target: 'Amazon S3 with GuardDuty Malware Protection',
          kind: 'account',
        }
      : {
          package: '@leyyo/scanner-aws',
          target:
            'MinIO standing in for Amazon S3, the GuardDuty tag written by the test (pgsty/minio:RELEASE.2026-08-04T00-00-00Z)',
          kind: 'emulator',
        },
  );
  const client = new s3.S3Client({
    region: options.region,
    ...(options.endpoint === undefined ? {} : { endpoint: options.endpoint, forcePathStyle: true }),
    ...(options.accessKeyId === undefined
      ? {}
      : {
          credentials: {
            accessKeyId: options.accessKeyId,
            secretAccessKey: options.secretAccessKey ?? '',
          },
        }),
  });

  /** Writes the object, then the GuardDuty tag with `status` (none when missing). */
  const put = async (object: ScanObject, content: Uint8Array, status?: string): Promise<void> => {
    await client.send(
      new s3.PutObjectCommand({ Bucket: object.bucket, Key: object.key, Body: content }),
    );
    if (status !== undefined) {
      await client.send(
        new s3.PutObjectTaggingCommand({
          Bucket: object.bucket,
          Key: object.key,
          Tagging: { TagSet: [{ Key: SCANNER_AWS_STATUS_TAG, Value: status }] },
        }),
      );
    }
  };

  const key = (name: string): string => `leyyo-scanner-aws/${String(process.pid)}/${name}`;

  // Before the suite's own hooks: the bucket exists when the suite opens the connection.
  beforeAll(async () => {
    try {
      await client.send(new s3.CreateBucketCommand({ Bucket: options.bucket }));
    } catch (e) {
      const name = (e as { name?: unknown }).name;
      if (name !== 'BucketAlreadyOwnedByYou' && name !== 'BucketAlreadyExists') {
        throw e;
      }
    }
  });

  afterAll(() => {
    scanners.$testReset();
    client.destroy();
  });

  scannerSuite({
    attach: (name) => ScannerAws.create(name).configure(options).attach(),
    content: false,
    objects: {
      bucket: options.bucket,
      put: (object, content) =>
        put(
          object,
          content,
          decoder.decode(content) === EICAR ? 'THREATS_FOUND' : 'NO_THREATS_FOUND',
        ),
    },
    timeoutMs: 30_000,
  });

  describe('verdicts the suite does not cover', () => {
    let scanner: ScannerAws;

    beforeAll(async () => {
      scanner = ScannerAws.create('verdicts').configure(options).attach();
      await scanner.connect();
    });

    afterAll(async () => {
      await scanner.close();
    });

    test('[scanner-t68] an object without the tag stays pending until waitMs ends', async () => {
      const object = { bucket: options.bucket, key: key('untagged.txt') };
      await put(object, new TextEncoder().encode('not scanned yet'));
      const startedAt = Date.now();
      const result = await scanner.scanObject(object, { waitMs: 300, pollMs: 100 });
      assert.equal(result.verdict, 'pending');
      assert.ok(Date.now() - startedAt >= 250);
    });

    test('[scanner-t69] a skipped scan (ACCESS_DENIED) is ScannerSystemError with the value as reason', async () => {
      const object = { bucket: options.bucket, key: key('denied.txt') };
      await put(object, new TextEncoder().encode('denied'), 'ACCESS_DENIED');
      const error = await testTool.rejectionOf(scanner.scanObject(object));
      assert.ok(error instanceof ScannerSystemError);
      assert.equal(error.params['reason'], 'ACCESS_DENIED');
    });

    test('[scanner-t70] a missing object is ScannerSystemError object-not-found', async () => {
      const object = { bucket: options.bucket, key: key('never-written.txt') };
      const error = await testTool.rejectionOf(scanner.scanObject(object));
      assert.ok(error instanceof ScannerSystemError);
      assert.equal(error.params['reason'], 'object-not-found');
    });
  });
});
