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
import { azure } from '@leyyo/scanner-azure/sdk';
import {
  SCANNER_AZURE_CONFIG,
  SCANNER_AZURE_RESULT_TAG,
  ScannerAzure,
  ScannerAzureConfig,
  type ScannerAzureOptions,
} from '@leyyo/scanner-azure';

/** Azurite's connection string; the fake never sends a request with it. */
const DEV = 'UseDevelopmentStorage=true';

/** A tag read of the fake: its answer, or an error it throws. */
type TagsAnswer = (url: string, signal?: azure.BlobGetTagsOptions['abortSignal']) => unknown;

/**
 * Makes the Blob client a fake: the container exists unless `exists` says otherwise, and
 * `getTags` answers with `tags`. The URLs of the blobs asked for are in the list it returns.
 */
function fakeBlob(tags: TagsAnswer, exists = true): string[] {
  const asked: string[] = [];
  vi.spyOn(azure.ContainerClient.prototype, 'exists').mockResolvedValue(exists);
  vi.spyOn(azure.BlobClient.prototype, 'getTags').mockImplementation(async function (
    this: { url: string },
    options?: azure.BlobGetTagsOptions,
  ) {
    asked.push(this.url);
    return (await tags(this.url, options?.abortSignal)) as never;
  });
  return asked;
}

/** The tags of a blob Defender scanned with this result, or of one it has not scanned yet. */
const tagged =
  (result?: string): TagsAnswer =>
  () => ({
    tags: {
      owner: 'uploads',
      ...(result === undefined
        ? {}
        : { [SCANNER_AZURE_RESULT_TAG]: result, 'Malware Scanning scan time UTC': '2026-11-26' }),
    },
  });

/** A `RestError` of the Blob service: its code and status. */
function restError(code: string | undefined, statusCode?: number): Error {
  return Object.assign(new Error(code ?? 'error'), {
    name: 'RestError',
    ...(code === undefined ? {} : { code }),
    ...(statusCode === undefined ? {} : { statusCode }),
  });
}

/** An opened connection to the fake account. */
async function opened(options: Partial<ScannerAzureOptions> = {}): Promise<ScannerAzure> {
  const scanner = ScannerAzure.create()
    .configure({ container: 'uploads', connectionString: DEV, ...options })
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
  test('[scanner-t71] scans objects, never content: canScan is false and scan() is unsupported', async () => {
    fakeBlob(tagged());
    const scanner = await opened();
    assert.equal(scanner.tech, 'azure');
    assert.equal(scanner.canScan, false);
    assert.equal(scanner.canScanObject, true);
    assert.equal(
      await testTool.rejectionCodeOf(() => scanner.scan(new Uint8Array(1))),
      'leyyo.scanner.unsupported',
    );
    await scanner.close();
  });
});

describe('the Defender tag', () => {
  test('[scanner-t72] No threats found is clean, Malicious infected without names, no tag pending; the blob and its version are asked', async () => {
    let result: string | undefined = 'No threats found';
    const asked = fakeBlob((url) => tagged(result)(url));
    const scanner = await opened();
    testMatch.same(await scanner.scanObject(object), {
      verdict: 'clean',
      threats: [],
      engines: ['main'],
    });
    result = 'Malicious';
    testMatch.same(
      await scanner.scanObject({ ...object, version: '2026-11-26T10:00:00.0000000Z' }),
      {
        verdict: 'infected',
        threats: [],
        engines: ['main'],
      },
    );
    result = undefined;
    assert.equal((await scanner.scanObject(object)).verdict, 'pending');
    assert.equal(asked.length, 3);
    assert.ok(asked.every((u) => u.includes('/uploads/avatars/42.png')));
    assert.ok(asked[1]?.includes('versionid=2026-11-26T10%3A00%3A00.0000000Z'), asked[1]);
    assert.ok(!(asked[0]?.includes('versionid') ?? true));
    await scanner.close();
  });

  test('[scanner-t73] Error, Not scanned and an unknown value are never clean: ScannerSystemError with the value as reason', async () => {
    let result = '';
    fakeBlob((url) => tagged(result)(url));
    const scanner = await opened();
    for (const value of ['Error', 'Not scanned', 'Scan timed out', 'Something new']) {
      result = value;
      const error = await testTool.rejectionOf(scanner.scanObject(object));
      assert.ok(error instanceof ScannerSystemError, value);
      testMatch.like(error.params, { connection: 'main', op: 'scan-object', reason: value });
    }
    await scanner.close();
  });

  test('[scanner-t74] a missing blob, version or container is ScannerSystemError object-not-found, never pending', async () => {
    let error = restError('BlobNotFound', 404);
    fakeBlob(() => {
      throw error;
    });
    const scanner = await opened();
    for (const e of [
      restError('BlobNotFound', 404),
      restError('ContainerNotFound', 404),
      restError(undefined, 404),
    ]) {
      error = e;
      const rejection = await testTool.rejectionOf(scanner.scanObject(object, { waitMs: 50 }));
      assert.ok(rejection instanceof ScannerSystemError);
      assert.equal(rejection.params['reason'], 'object-not-found');
    }
    await scanner.close();
  });
});

describe('errors', () => {
  test('[scanner-t75] ServerBusy and 429/503 are ScannerQuotaError, timeouts ScannerTimeoutError, network failures ScannerUnavailableError, the rest (auth too) ScannerSystemError', () => {
    const scanner = ScannerAzure.create()
      .configure({ container: 'uploads', connectionString: DEV })
      .attach();
    const cases: [unknown, typeof BaseError][] = [
      [restError('ServerBusy', 503), ScannerQuotaError],
      [restError(undefined, 429), ScannerQuotaError],
      [restError(undefined, 503), ScannerQuotaError],
      [restError('OperationTimedOut', 500), ScannerTimeoutError],
      [Object.assign(new Error('aborted'), { name: 'AbortError' }), ScannerTimeoutError],
      [restError(undefined, 504), ScannerTimeoutError],
      [restError('REQUEST_SEND_ERROR'), ScannerUnavailableError],
      [Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }), ScannerUnavailableError],
      [restError('AuthenticationFailed', 403), ScannerSystemError],
      [restError('AuthorizationPermissionMismatch', 403), ScannerSystemError],
      [restError('InternalError', 500), ScannerSystemError],
      [new Error('odd'), ScannerSystemError],
    ];
    for (const [error, cls] of cases) {
      assert.ok(scanner.mapError(error, 'scan-object') instanceof cls, String(error));
    }
    // The fields of the library's error (its request, with a SAS in the URL) never reach the params.
    const mapped = scanner.mapError(restError('AuthenticationFailed', 403), 'scan-object');
    testMatch.same(mapped.params, { connection: 'main', driver: 'azure', op: 'scan-object' });
  });

  test('[scanner-t121] the fields of the library error (its request with a SAS) are sensitive values of the mapped error, never in its params, its JSON or a log line', () => {
    const scanner = ScannerAzure.create()
      .configure({ container: 'uploads', connectionString: DEV })
      .attach();
    const original = Object.assign(restError('AuthenticationFailed', 403), {
      request: { url: 'https://acct.blob.core.windows.net/uploads/a.png?sv=2024&sig=sas-secret' },
    });
    const mapped = scanner.mapError(original, 'scan-object');
    testMatch.like(mapped.sensitive, {
      request: { url: 'https://acct.blob.core.windows.net/uploads/a.png?sv=2024&sig=sas-secret' },
    });
    testMatch.same(mapped.params, { connection: 'main', driver: 'azure', op: 'scan-object' });
    const lines = logger.$testCapture();
    try {
      logger.error('the scan failed', mapped);
      for (const text of [JSON.stringify(mapped), JSON.stringify(lines)]) {
        assert.ok(!text.includes('sas-secret'), text);
      }
      assert.equal(lines.length, 1);
    } finally {
      logger.$testReset();
    }
  });

  test('[scanner-t76] opening checks the watched container: a missing one is ScannerSystemError container-not-found', async () => {
    fakeBlob(tagged(), false);
    const scanner = ScannerAzure.create()
      .configure({ container: 'gone', connectionString: DEV })
      .attach();
    const error = await testTool.rejectionOf(scanner.connect());
    assert.ok(error instanceof ScannerSystemError);
    testMatch.like(error.params, { op: 'connect', reason: 'container-not-found' });
    assert.equal(scanner.isConnected, false);
  });

  test('[scanner-t77] a call longer than timeoutMs is aborted: ScannerTimeoutError', async () => {
    fakeBlob(
      (_url, signal) =>
        new Promise((_resolve, reject) => {
          signal?.addEventListener('abort', () => {
            reject(Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' }));
          });
        }),
    );
    const scanner = await opened({ timeoutMs: 50 });
    const error = await testTool.rejectionOf(scanner.scanObject(object));
    assert.ok(error instanceof ScannerTimeoutError);
    await scanner.close();
  });
});

describe('setup', () => {
  test('[scanner-t78] the account comes from one source: none, or two, fail at open; a wrong timeoutMs too', async () => {
    fakeBlob(tagged());
    const none = ScannerAzure.create('none').configure({ container: 'uploads' }).attach();
    assert.equal(
      await testTool.rejectionCodeOf(() => none.connect()),
      'leyyo.scanner.azure.missing-account',
    );
    const two = ScannerAzure.create('two')
      .configure({
        container: 'uploads',
        connectionString: DEV,
        clientId: 'app',
        tenantId: 'tenant',
        clientSecret: 'secret',
      })
      .attach();
    assert.equal(
      await testTool.rejectionCodeOf(() => two.connect()),
      'leyyo.scanner.azure.repeated-credential',
    );
    const wrong = ScannerAzure.create('wrong')
      .configure({ container: 'uploads', connectionString: DEV, timeoutMs: 1.5 })
      .attach();
    assert.equal(
      await testTool.rejectionCodeOf(() => wrong.connect()),
      'leyyo.scanner.azure.invalid-option',
    );
    // A URL with a SAS opens as it is.
    const sas = ScannerAzure.create('sas')
      .configure({ container: 'uploads', url: 'https://acme.blob.core.windows.net/?sv=1&sig=x' })
      .attach();
    await sas.connect();
    assert.equal(sas.native.url, 'https://acme.blob.core.windows.net/?sv=1&sig=x');
    await sas.close();
  });

  test('[scanner-t79] reads SCANNER_AZURE_* with the Entra ID fields of @leyyo/cloud-azure; a named connection its own keys', () => {
    vi.stubEnv('SCANNER_AZURE_CONTAINER', 'uploads');
    vi.stubEnv('SCANNER_AZURE_CONNECTION_STRING', DEV);
    vi.stubEnv('SCANNER_AZURE_TIMEOUT_MS', '5000');
    vi.stubEnv('SCANNER_AZURE_AVATARS_CONTAINER', 'avatars');
    vi.stubEnv('SCANNER_AZURE_AVATARS_URL', 'https://acme.blob.core.windows.net');
    vi.stubEnv('SCANNER_AZURE_AVATARS_TENANT_ID', 'tenant');
    vi.stubEnv('SCANNER_AZURE_AVATARS_CLIENT_ID', 'app');
    vi.stubEnv('SCANNER_AZURE_AVATARS_FEDERATED_TOKEN_FILE', '/var/run/token');
    const main = ScannerAzure.configure(SCANNER_AZURE_CONFIG).attach();
    const avatars = ScannerAzure.named('avatars').configure(SCANNER_AZURE_CONFIG).attach();
    config.load({ sources: [envSource()] });
    testMatch.like(main.$leyyo.options(), {
      container: 'uploads',
      connectionString: DEV,
      timeoutMs: 5000,
    });
    testMatch.like(avatars.$leyyo.options(), {
      container: 'avatars',
      url: 'https://acme.blob.core.windows.net',
      tenantId: 'tenant',
      clientId: 'app',
      federatedTokenFile: '/var/run/token',
    });
  });

  test('[scanner-t80] the connection fields are sealed, so a change while running never touches them; the timeout stays open', () => {
    const sealed = registry
      .decoratorsOf(ScannerAzureConfig, { def: registry.get(Sealed) })
      .map((e) => e.member)
      .sort();
    assert.ok(!sealed.includes('timeoutMs'));
    for (const field of [
      'connectionString',
      'container',
      'url',
      'tenantId',
      'clientSecret',
      'insecure',
    ]) {
      assert.ok(sealed.includes(field), field);
    }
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

  const PLAIN =
    'DefaultEndpointsProtocol=http;AccountName=acme;AccountKey=a2V5;EndpointSuffix=core.windows.net';

  test('[scanner-t116] an http blob endpoint off loopback is refused in production, from a URL or a connection string; https and Azurite go', async () => {
    load('production');
    fakeBlob(tagged());
    for (const [name, options] of [
      ['url', { url: 'http://acme.blob.core.windows.net/?sv=1&sig=x' }],
      ['string', { connectionString: PLAIN }],
      [
        'endpoint',
        {
          connectionString:
            'BlobEndpoint=http://blob.corp.example;SharedAccessSignature=sv=1&sig=x',
        },
      ],
    ] as const) {
      const scanner = ScannerAzure.create(name)
        .configure({ container: 'uploads', ...options })
        .attach();
      const error = await testTool.rejectionOf(scanner.connect());
      assert.ok(error instanceof DeveloperError);
      assert.equal(error.code, 'leyyo.core.transport.refused');
      testMatch.like(error.params, { kind: 'azure', name, tls: 'none', hasCredentials: true });
      // The SAS and the key never reach the report.
      assert.ok(!JSON.stringify(error.params).includes('sig='), name);
    }
    for (const [name, options] of [
      ['https', { url: 'https://acme.blob.core.windows.net/?sv=1&sig=x' }],
      ['azurite', { connectionString: DEV }],
    ] as const) {
      const scanner = ScannerAzure.create(name)
        .configure({ container: 'uploads', ...options })
        .attach();
      await scanner.connect();
      await scanner.close();
    }
    testMatch.same(transportPolicy.exceptions(), []);
  });

  test('[scanner-t117] an exception from the options or SCANNER_AZURE_INSECURE_REASON lets an http endpoint through; a blank reason is refused in production', async () => {
    load('production', {
      SCANNER_AZURE_CONTAINER: 'uploads',
      SCANNER_AZURE_CONNECTION_STRING: PLAIN,
      SCANNER_AZURE_INSECURE_REASON: 'storage proxy on a closed network',
    });
    fakeBlob(tagged());
    const main = ScannerAzure.configure(SCANNER_AZURE_CONFIG).attach();
    await main.connect();
    await main.close();
    testMatch.like(transportPolicy.exceptions(), [
      {
        kind: 'azure',
        name: 'main',
        address: 'http://acme.blob.core.windows.net',
        tls: 'none',
        reason: 'storage proxy on a closed network',
      },
    ]);
    const blank = ScannerAzure.create('blank')
      .configure({ container: 'uploads', connectionString: PLAIN, insecure: { reason: '' } })
      .attach();
    const error = await testTool.rejectionOf(blank.connect());
    assert.equal((error as DeveloperError).code, 'leyyo.core.transport.no-reason');
  });
});
