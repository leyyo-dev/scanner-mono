import { afterEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import type { BaseError } from '@leyyo/core';
import {
  config,
  connections,
  DeveloperError,
  envSource,
  logger,
  registry,
  Sealed,
  transportPolicy,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  scanners,
  ScannerQuotaError,
  ScannerSystemError,
  ScannerTimeoutError,
  ScannerUnavailableError,
  type ScanObject,
} from '@leyyo/scanner';
import { s3 } from '@leyyo/scanner-aws/sdk';
import {
  SCANNER_AWS_CONFIG,
  SCANNER_AWS_STATUS_TAG,
  ScannerAws,
  ScannerAwsConfig,
  type ScannerAwsOptions,
} from '@leyyo/scanner-aws';

/** What the fake S3 was sent: the command's name and its input. */
interface Sent {
  readonly command: string;
  readonly input: Record<string, unknown>;
}

/** An answer of the fake S3 to a command: its output, or an error it throws. */
type Answer = (input: Record<string, unknown>, signal?: AbortSignal) => unknown;

/**
 * Makes `S3Client.send` a fake: `HeadBucket` answers `{}` unless `answers` says otherwise. Every
 * command it gets is in the list it returns.
 */
function fakeS3(answers: Readonly<Record<string, Answer>> = {}): Sent[] {
  const sent: Sent[] = [];
  vi.spyOn(s3.S3Client.prototype, 'send').mockImplementation((async (
    command: { constructor: { name: string }; input: Record<string, unknown> },
    options?: { abortSignal?: AbortSignal },
  ) => {
    const name = command.constructor.name;
    sent.push({ command: name, input: command.input });
    const answer = answers[name];
    return answer === undefined ? {} : await answer(command.input, options?.abortSignal);
  }) as never);
  return sent;
}

/** An error of the AWS SDK: its name and HTTP status. */
function sdkError(name: string, status?: number): Error {
  return Object.assign(new Error(name), {
    name,
    ...(status === undefined ? {} : { $metadata: { httpStatusCode: status } }),
  });
}

/** The answer of `GetObjectTagging` with the GuardDuty tag of this value, or without it. */
function tagged(status?: string): Answer {
  return () => ({
    TagSet: [
      { Key: 'owner', Value: 'uploads' },
      ...(status === undefined ? [] : [{ Key: SCANNER_AWS_STATUS_TAG, Value: status }]),
    ],
  });
}

/** An opened connection to the fake S3. */
async function opened(options: Partial<ScannerAwsOptions> = {}): Promise<ScannerAws> {
  const scanner = ScannerAws.create()
    .configure({ bucket: 'uploads', region: 'eu-central-1', ...options })
    .attach();
  await scanner.connect();
  return scanner;
}

const object: ScanObject = { bucket: 'uploads', key: 'avatars/42.png' };

afterEach(() => {
  connections.$testReset();
  scanners.$testReset();
  config.$testReset();
  vi.unstubAllEnvs();
});

describe('objects only', () => {
  test('[scanner-t58] scans objects, never content: canScan is false and scan() is unsupported', async () => {
    fakeS3();
    const scanner = await opened();
    assert.equal(scanner.tech, 'aws');
    assert.equal(scanner.canScan, false);
    assert.equal(scanner.canScanObject, true);
    assert.equal(
      await testTool.rejectionCodeOf(() => scanner.scan(new Uint8Array(1))),
      'leyyo.scanner.unsupported',
    );
    await scanner.close();
  });
});

describe('the GuardDuty tag', () => {
  test('[scanner-t59] NO_THREATS_FOUND is clean, THREATS_FOUND infected without names, no tag pending; the object and its version are asked', async () => {
    let status: string | undefined = 'NO_THREATS_FOUND';
    const sent = fakeS3({ GetObjectTaggingCommand: (input) => tagged(status)(input) });
    const scanner = await opened();
    testMatch.same(await scanner.scanObject(object), {
      verdict: 'clean',
      threats: [],
      engines: ['main'],
    });
    status = 'THREATS_FOUND';
    testMatch.same(await scanner.scanObject({ ...object, version: 'v2' }), {
      verdict: 'infected',
      threats: [],
      engines: ['main'],
    });
    status = undefined;
    assert.equal((await scanner.scanObject(object)).verdict, 'pending');
    testMatch.same(sent, [
      { command: 'HeadBucketCommand', input: { Bucket: 'uploads' } },
      { command: 'GetObjectTaggingCommand', input: { Bucket: 'uploads', Key: 'avatars/42.png' } },
      {
        command: 'GetObjectTaggingCommand',
        input: { Bucket: 'uploads', Key: 'avatars/42.png', VersionId: 'v2' },
      },
      { command: 'GetObjectTaggingCommand', input: { Bucket: 'uploads', Key: 'avatars/42.png' } },
    ]);
    await scanner.close();
  });

  test('[scanner-t60] UNSUPPORTED, ACCESS_DENIED, FAILED and an unknown value are never clean: ScannerSystemError with the value as reason', async () => {
    let status = '';
    fakeS3({ GetObjectTaggingCommand: (input) => tagged(status)(input) });
    const scanner = await opened();
    for (const value of ['UNSUPPORTED', 'ACCESS_DENIED', 'FAILED', 'SOMETHING_NEW']) {
      status = value;
      const error = await testTool.rejectionOf(scanner.scanObject(object));
      assert.ok(error instanceof ScannerSystemError, value);
      testMatch.like(error.params, { connection: 'main', op: 'scan-object', reason: value });
    }
    await scanner.close();
  });

  test('[scanner-t61] a missing object or version is ScannerSystemError object-not-found, never pending', async () => {
    let error: Error = sdkError('NoSuchKey', 404);
    fakeS3({
      GetObjectTaggingCommand: () => {
        throw error;
      },
    });
    const scanner = await opened();
    for (const e of [
      sdkError('NoSuchKey', 404),
      sdkError('NoSuchVersion', 404),
      sdkError('X', 404),
    ]) {
      error = e;
      const rejection = await testTool.rejectionOf(scanner.scanObject(object, { waitMs: 50 }));
      assert.ok(rejection instanceof ScannerSystemError, e.name);
      assert.equal(rejection.params['reason'], 'object-not-found');
    }
    await scanner.close();
  });
});

describe('errors', () => {
  test('[scanner-t62] throttling is ScannerQuotaError, timeouts ScannerTimeoutError, network codes ScannerUnavailableError, the rest (auth too) ScannerSystemError', () => {
    const scanner = ScannerAws.create().configure({ bucket: 'uploads' }).attach();
    const cases: [unknown, typeof BaseError][] = [
      [sdkError('SlowDown', 503), ScannerQuotaError],
      [sdkError('ThrottlingException', 400), ScannerQuotaError],
      [sdkError('TooManyRequestsException'), ScannerQuotaError],
      [sdkError('Unknown', 429), ScannerQuotaError],
      [sdkError('Unknown', 503), ScannerQuotaError],
      [sdkError('RequestTimeout', 400), ScannerTimeoutError],
      [sdkError('TimeoutError'), ScannerTimeoutError],
      [sdkError('AbortError'), ScannerTimeoutError],
      [sdkError('Unknown', 504), ScannerTimeoutError],
      [Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }), ScannerUnavailableError],
      [Object.assign(new Error('dns'), { code: 'ENOTFOUND' }), ScannerUnavailableError],
      [sdkError('AccessDenied', 403), ScannerSystemError],
      [sdkError('InvalidAccessKeyId', 403), ScannerSystemError],
      [sdkError('SignatureDoesNotMatch', 403), ScannerSystemError],
      [sdkError('CredentialsProviderError'), ScannerSystemError],
      [sdkError('InternalError', 500), ScannerSystemError],
      [new Error('odd'), ScannerSystemError],
    ];
    for (const [error, cls] of cases) {
      assert.ok(scanner.mapError(error, 'scan-object') instanceof cls, String(error));
    }
    // The fields of the SDK's error (its message, its request) never reach the params.
    const mapped = scanner.mapError(sdkError('AccessDenied', 403), 'scan-object');
    testMatch.same(mapped.params, { connection: 'main', driver: 'aws', op: 'scan-object' });
  });

  test('[scanner-t63] opening asks S3 for the watched bucket: a missing one is ScannerSystemError bucket-not-found', async () => {
    fakeS3({
      HeadBucketCommand: () => {
        throw sdkError('NotFound', 404);
      },
    });
    const scanner = ScannerAws.create().configure({ bucket: 'gone' }).attach();
    const error = await testTool.rejectionOf(scanner.connect());
    assert.ok(error instanceof ScannerSystemError);
    testMatch.like(error.params, { op: 'connect', reason: 'bucket-not-found' });
    assert.equal(scanner.isConnected, false);
  });

  test('[scanner-t64] a call longer than timeoutMs is aborted: ScannerTimeoutError', async () => {
    fakeS3({
      GetObjectTaggingCommand: (_input, signal) =>
        new Promise((_resolve, reject) => {
          signal?.addEventListener('abort', () => {
            reject(sdkError('AbortError'));
          });
        }),
    });
    const scanner = await opened({ timeoutMs: 50 });
    const error = await testTool.rejectionOf(scanner.scanObject(object));
    assert.ok(error instanceof ScannerTimeoutError);
    await scanner.close();
  });

  test('[scanner-t120] the fields of the SDK error are sensitive values of the mapped error, never in its params, its JSON or a log line', () => {
    const scanner = ScannerAws.create().configure({ bucket: 'uploads' }).attach();
    const original = Object.assign(sdkError('AccessDenied', 403), {
      $metadata: { httpStatusCode: 403, requestId: 'request-id-secret' },
      $response: { headers: { authorization: 'AWS4-HMAC-SHA256 signature-secret' } },
    });
    const mapped = scanner.mapError(original, 'scan-object');
    testMatch.like(mapped.sensitive, {
      $metadata: { requestId: 'request-id-secret' },
      $response: { headers: { authorization: 'AWS4-HMAC-SHA256 signature-secret' } },
    });
    testMatch.same(mapped.params, { connection: 'main', driver: 'aws', op: 'scan-object' });
    const lines = logger.$testCapture();
    try {
      logger.error('the scan failed', mapped);
      for (const text of [JSON.stringify(mapped), JSON.stringify(lines)]) {
        assert.ok(!text.includes('request-id-secret'), text);
        assert.ok(!text.includes('signature-secret'), text);
      }
      assert.equal(lines.length, 1);
    } finally {
      logger.$testReset();
    }
  });
});

describe('setup', () => {
  /** The client config a connection builds when it opens. */
  const clientConfigOf = (scanner: ScannerAws): Record<string, unknown> =>
    (scanner as unknown as { _configOf(): Record<string, unknown> })._configOf();

  test('[scanner-t65] the options set the endpoint, the region, the path style and a role of @leyyo/cloud-aws; a wrong timeoutMs fails', async () => {
    const scanner = ScannerAws.create()
      .configure({
        bucket: 'uploads',
        region: 'eu-central-1',
        endpoint: 'http://localhost:9000',
        forcePathStyle: true,
        roleArn: 'arn:aws:iam::1:role/scanner',
      })
      .native({ maxAttempts: 2 })
      .attach();
    const client = clientConfigOf(scanner);
    testMatch.like(client, {
      region: 'eu-central-1',
      endpoint: 'http://localhost:9000',
      forcePathStyle: true,
      maxAttempts: 2,
    });
    assert.equal(typeof client['credentials'], 'function');
    const plain = ScannerAws.create('plain').configure({ bucket: 'uploads' }).attach();
    assert.equal(clientConfigOf(plain)['credentials'], undefined);
    const wrong = ScannerAws.create('wrong')
      .configure({ bucket: 'uploads', timeoutMs: -1 })
      .attach();
    assert.equal(
      await testTool.rejectionCodeOf(() => wrong.connect()),
      'leyyo.scanner.aws.invalid-option',
    );
  });

  test('[scanner-t66] reads SCANNER_AWS_*, the variables of the AWS SDK as aliases; a named connection its own keys', () => {
    vi.stubEnv('AWS_REGION', 'eu-west-1');
    vi.stubEnv('AWS_ENDPOINT_URL', 'http://localstack:4566');
    vi.stubEnv('AWS_ENDPOINT_URL_S3', undefined);
    vi.stubEnv('SCANNER_AWS_BUCKET', 'uploads');
    vi.stubEnv('SCANNER_AWS_REGION', undefined);
    vi.stubEnv('SCANNER_AWS_ENDPOINT', undefined);
    vi.stubEnv('SCANNER_AWS_TIMEOUT_MS', '5000');
    vi.stubEnv('SCANNER_AWS_AVATARS_BUCKET', 'avatars');
    vi.stubEnv('SCANNER_AWS_AVATARS_FORCE_PATH_STYLE', 'true');
    vi.stubEnv('SCANNER_AWS_AVATARS_ACCESS_KEY_ID', 'id');
    vi.stubEnv('SCANNER_AWS_AVATARS_SECRET_ACCESS_KEY', 'secret');
    const main = ScannerAws.configure(SCANNER_AWS_CONFIG).attach();
    const avatars = ScannerAws.named('avatars').configure(SCANNER_AWS_CONFIG).attach();
    config.load({ sources: [envSource()] });
    testMatch.like(main.$leyyo.options(), {
      bucket: 'uploads',
      region: 'eu-west-1',
      endpoint: 'http://localstack:4566',
      timeoutMs: 5000,
    });
    testMatch.like(avatars.$leyyo.options(), {
      bucket: 'avatars',
      forcePathStyle: true,
      accessKeyId: 'id',
      secretAccessKey: 'secret',
    });
  });

  test('[scanner-t67] the connection fields are sealed, so a change while running never touches them; the timeout stays open', () => {
    const sealed = registry
      .decoratorsOf(ScannerAwsConfig, { def: registry.get(Sealed) })
      .map((e) => e.member)
      .sort();
    testMatch.same(sealed, [
      'accessKeyId',
      'bucket',
      'endpoint',
      'externalId',
      'forcePathStyle',
      'insecure',
      'profile',
      'region',
      'roleArn',
      'roleSessionName',
      'secretAccessKey',
      'sessionToken',
      'webIdentityTokenFile',
    ]);
  });
});

describe('transport policy (common-1660)', () => {
  afterEach(() => {
    config.$testReset();
    transportPolicy.$testReset();
    vi.restoreAllMocks();
  });

  /** Loads a config of `environment` with `values`. */
  const load = (environment: string, values: Record<string, string> = {}): void => {
    config.load({ sources: [testTool.source({ DEPLOY_ENV: environment, ...values })] });
  };

  test('[scanner-t118] an http endpoint off loopback is refused in production before any request; https, loopback and no endpoint go', async () => {
    load('production');
    const sent = fakeS3();
    const plain = ScannerAws.create('plain')
      .configure({ bucket: 'uploads', region: 'eu-central-1', endpoint: 'http://s3.corp.example' })
      .attach();
    const error = await testTool.rejectionOf(plain.connect());
    assert.ok(error instanceof DeveloperError);
    assert.equal(error.code, 'leyyo.core.transport.refused');
    testMatch.like(error.params, {
      kind: 'aws',
      name: 'plain',
      address: 'http://s3.corp.example',
      tls: 'none',
    });
    assert.equal(sent.length, 0);
    for (const [name, endpoint] of [
      ['https', 'https://s3.corp.example'],
      ['local', 'http://localhost:9000'],
      ['aws', undefined],
    ] as const) {
      const scanner = ScannerAws.create(name)
        .configure({ bucket: 'uploads', region: 'eu-central-1', endpoint })
        .attach();
      await scanner.connect();
      await scanner.close();
    }
    assert.equal(sent.length, 3);
    testMatch.same(transportPolicy.exceptions(), []);
  });

  test('[scanner-t119] an exception from the options or SCANNER_AWS_INSECURE_REASON lets an http endpoint through; a blank reason is refused in production', async () => {
    load('production', {
      SCANNER_AWS_BUCKET: 'uploads',
      SCANNER_AWS_REGION: 'eu-central-1',
      SCANNER_AWS_ENDPOINT: 'http://s3.corp.example',
      SCANNER_AWS_INSECURE_REASON: 'storage on a closed network',
    });
    fakeS3();
    const main = ScannerAws.configure(SCANNER_AWS_CONFIG).attach();
    await main.connect();
    await main.close();
    testMatch.like(transportPolicy.exceptions(), [
      {
        kind: 'aws',
        name: 'main',
        address: 'http://s3.corp.example',
        tls: 'none',
        reason: 'storage on a closed network',
      },
    ]);
    const blank = ScannerAws.create('blank')
      .configure({
        bucket: 'uploads',
        endpoint: 'http://s3.corp.example',
        insecure: { reason: '' },
      })
      .attach();
    const error = await testTool.rejectionOf(blank.connect());
    assert.equal((error as DeveloperError).code, 'leyyo.core.transport.no-reason');
  });
});
