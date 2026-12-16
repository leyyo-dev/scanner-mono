import type { S3Client, S3ClientConfig } from '@aws-sdk/client-s3';
import { DeveloperError, transportPolicy, type HookSet } from '@leyyo/core';
import { awsCredentials } from '@leyyo/cloud-aws';
import {
  ScannerBase,
  type EventFinding,
  ScannerQuotaError,
  ScannerSetup,
  ScannerSystemError,
  ScannerTimeoutError,
  ScannerUnavailableError,
  type ScanFinding,
  type ScanObject,
  type ScannerErrorClass,
  type ScannerHook,
  type ScannerSettings,
} from '@leyyo/scanner';
import { ScannerAwsConfig, type ScannerAwsOptions } from './config/aws.config.ts';
import { s3Sdk } from './s3-sdk.ts';

/**
 * The S3 object tag GuardDuty Malware Protection for S3 writes on every object it scanned, when
 * tagging is enabled on the protection plan. Its values: `NO_THREATS_FOUND`, `THREATS_FOUND`,
 * `UNSUPPORTED`, `ACCESS_DENIED`, `FAILED`
 * (https://docs.aws.amazon.com/guardduty/latest/ug/monitoring-malware-protection-s3-scans-gdu.html).
 */
export const SCANNER_AWS_STATUS_TAG = 'GuardDutyMalwareScanStatus';

/**
 * The library's own options of `.native(...)`: the AWS SDK's client options (`requestHandler`,
 * `maxAttempts`, a credential provider, ...). The endpoint, the region, the credentials and the
 * path style are the options'.
 */
export type ScannerAwsNative = Omit<
  S3ClientConfig,
  'endpoint' | 'region' | 'credentials' | 'forcePathStyle'
>;

/** The setup of `ScannerAws`: `.configure(...)`, `.native(...)` with the AWS SDK's client options, `.attach()`. */
export class ScannerAwsSetup extends ScannerSetup<
  ScannerAws,
  ScannerAwsOptions,
  ScannerAwsOptions,
  ScannerAwsNative
> {}

/** How long one call to S3 may take by default: 30 seconds, a ceiling for a tag read. */
const DEFAULT_TIMEOUT_MS = 30_000;

/** The finding of each verdict value of the tag; any other value is a `ScannerSystemError`. */
const FINDINGS: Readonly<Record<string, ScanFinding>> = {
  NO_THREATS_FOUND: { verdict: 'clean', threats: [] },
  // The tag names no threat; the finding of GuardDuty (with its detector) does.
  THREATS_FOUND: { verdict: 'infected', threats: [] },
};

/**
 * The EventBridge event of a scan result of GuardDuty Malware Protection for S3: `source`
 * `aws.guardduty`, `detail-type` `GuardDuty Malware Protection Object Scan Result`, the object in
 * `detail.s3ObjectDetails` (`bucketName`, `objectKey`, `versionId`) and the result in
 * `detail.scanResultDetails` (`scanResultStatus`, `threats[].name`)
 * (https://docs.aws.amazon.com/guardduty/latest/ug/monitor-with-eventbridge-s3-malware-protection.html).
 */
const EVENT_SOURCE = 'aws.guardduty';
const EVENT_TYPE = 'GuardDuty Malware Protection Object Scan Result';

/** Error names of S3 and of the SDK with a class of their own; the rest is `ScannerSystemError`. */
const NAMES: Readonly<Record<string, ScannerErrorClass>> = {
  // Throttling of S3 (and the S3-compatible storages): busy, never down (dsr.10.2).
  SlowDown: ScannerQuotaError,
  Throttling: ScannerQuotaError,
  ThrottlingException: ScannerQuotaError,
  TooManyRequestsException: ScannerQuotaError,
  RequestLimitExceeded: ScannerQuotaError,
  ServiceUnavailable: ScannerQuotaError,
  RequestTimeout: ScannerTimeoutError,
  RequestTimeoutException: ScannerTimeoutError,
  TimeoutError: ScannerTimeoutError,
  // Only the time limit of a call aborts it (`_bounded`): the driver passes no other signal.
  AbortError: ScannerTimeoutError,
  XMinioServerNotInitialized: ScannerUnavailableError,
};

/** HTTP statuses of an S3 answer whose error has no known name. */
const STATUSES: Readonly<Record<number, ScannerErrorClass>> = {
  429: ScannerQuotaError,
  503: ScannerQuotaError,
  504: ScannerTimeoutError,
};

/** Error names of an object (or a version of it) that does not exist. */
const MISSING = new Set(['NoSuchKey', 'NoSuchVersion', 'NotFound']);

/**
 * The verdicts of GuardDuty Malware Protection for S3, through the AWS SDK:
 * `ScannerAws.configure(SCANNER_AWS_CONFIG)` reads `SCANNER_AWS_*`,
 * `.configure({ bucket, region })` takes the options. It scans no content (`canScan` is false):
 * GuardDuty scans an object when it is written to a protected bucket and tags it, and `scanObject`
 * reads that tag, `GuardDutyMalwareScanStatus` (`GetObjectTagging`, with the version when given).
 * `NO_THREATS_FOUND` is clean, `THREATS_FOUND` infected (the tag names no threat), no tag yet
 * `pending`; `UNSUPPORTED`, `ACCESS_DENIED`, `FAILED` and any other value are `ScannerSystemError`
 * with the value as `reason`, and a missing object is `ScannerSystemError` with `object-not-found`.
 * Opening and the health check ask S3 for the watched bucket (`HeadBucket`). It also reads
 * GuardDuty's EventBridge event of a scan result (`verdictOf`, `scanners.receive`), with the threat
 * names the tag lacks. It fails closed: no failure gives `clean`.
 */
export class ScannerAws extends ScannerBase<S3Client, ScannerAwsOptions> {
  /** The setup of an AWS scanner connection. */
  static create(name?: string): ScannerAwsSetup {
    return new ScannerAwsSetup(
      name,
      (settings, n, library, hooks) => new ScannerAws(n, settings, library, hooks),
      ScannerAwsConfig,
    );
  }

  protected constructor(
    name: string,
    settings: ScannerSettings<ScannerAwsOptions, ScannerAwsOptions>,
    library: ScannerAwsNative | undefined,
    hooks: HookSet<ScannerHook> | undefined,
  ) {
    super('aws', name, settings, library, hooks);
  }

  /**
   * Makes the client from the options and asks S3 for the watched bucket.
   * @throws {DeveloperError} `leyyo.scanner.aws.invalid-option`; `leyyo.cloud.aws.*` when the
   * credential options don't fit together; `leyyo.core.transport.refused` for an `http://`
   * endpoint off loopback without an exception, `leyyo.core.transport.no-reason` for an exception
   * without a reason in `staging` or `production`.
   */
  protected async open(): Promise<S3Client> {
    const clientConfig = this._configOf();
    this._checkTransport();
    // The SDK loads with the first open, so importing the driver loads nothing.
    const { S3Client } = await s3Sdk.client();
    const client = new S3Client(clientConfig);
    try {
      await this._checkBucket(client, 'connect');
    } catch (e) {
      client.destroy();
      throw e;
    }
    return client;
  }

  protected shut(native: S3Client): Promise<void> {
    native.destroy();
    return Promise.resolve();
  }

  protected check(native: S3Client): Promise<void> {
    return this._checkBucket(native, 'ping');
  }

  /**
   * `HeadBucket` of the watched bucket.
   * @throws {ScannerSystemError} `bucket-not-found` when S3 does not know it.
   */
  private async _checkBucket(native: S3Client, op: string): Promise<void> {
    const bucket = this.resolved().bucket;
    const { HeadBucketCommand } = await s3Sdk.client();
    try {
      await this._bounded((o) => native.send(new HeadBucketCommand({ Bucket: bucket }), o));
    } catch (e) {
      // HeadBucket has no body, so a missing bucket is a bare 404.
      if (this._statusOf(e) === 404) {
        throw ScannerSystemError.from(e, {
          connection: this.name,
          driver: this.tech,
          op,
          reason: 'bucket-not-found',
        });
      }
      throw e;
    }
  }

  /**
   * The verdict GuardDuty wrote on the object.
   * @throws {ScannerSystemError} `object-not-found`, or the tag's value for a scan without a verdict.
   */
  protected override async inspectObject(
    native: S3Client,
    object: ScanObject,
  ): Promise<ScanFinding> {
    let tags: readonly { Key?: string | undefined; Value?: string | undefined }[];
    const { GetObjectTaggingCommand } = await s3Sdk.client();
    try {
      const answer = await this._bounded((o) =>
        native.send(
          new GetObjectTaggingCommand({
            Bucket: object.bucket,
            Key: object.key,
            ...(object.version === undefined ? {} : { VersionId: object.version }),
          }),
          o,
        ),
      );
      tags = answer.TagSet ?? [];
    } catch (e) {
      if (MISSING.has(String(this._fieldOf(e, 'name'))) || this._statusOf(e) === 404) {
        throw ScannerSystemError.from(e, {
          connection: this.name,
          driver: this.tech,
          op: 'scan-object',
          reason: 'object-not-found',
        });
      }
      throw e;
    }
    return this._findingOf(tags.find((t) => t.Key === SCANNER_AWS_STATUS_TAG)?.Value);
  }

  /**
   * The finding of a value of the tag: `pending` without one.
   * @throws {ScannerSystemError} with the value as `reason` for a scan without a verdict.
   */
  private _findingOf(status: string | undefined): ScanFinding {
    if (status === undefined) {
      return { verdict: 'pending', threats: [] };
    }
    const finding = FINDINGS[status];
    if (finding === undefined) {
      // UNSUPPORTED, ACCESS_DENIED, FAILED or a value of a later release: never clean.
      throw new ScannerSystemError({
        connection: this.name,
        driver: this.tech,
        op: 'scan-object',
        reason: status,
      });
    }
    return finding;
  }

  /**
   * GuardDuty's EventBridge event of a scan result (`EVENT_TYPE`), as it reaches the application
   * (an SQS message body, a Lambda event, an HTTP target): the object of `detail.s3ObjectDetails`,
   * `NO_THREATS_FOUND` clean, `THREATS_FOUND` infected with the names of `threats` (GuardDuty
   * reports the first threat it found), any other status a failure with the status as reason and
   * the skip reasons (`statusReasons`) as detail.
   */
  protected override readEvent(event: object): EventFinding | undefined {
    const e = event as { source?: unknown; 'detail-type'?: unknown; detail?: unknown };
    if (e.source !== EVENT_SOURCE || e['detail-type'] !== EVENT_TYPE) {
      return undefined;
    }
    const detail = this._recordOf(e.detail);
    const where = this._recordOf(detail['s3ObjectDetails']);
    const result = this._recordOf(detail['scanResultDetails']);
    const bucket = where['bucketName'];
    const key = where['objectKey'];
    const version = where['versionId'];
    const status = result['scanResultStatus'];
    if (typeof bucket !== 'string' || bucket === '') {
      return { invalid: 'detail.s3ObjectDetails.bucketName' };
    }
    if (typeof key !== 'string' || key === '') {
      return { invalid: 'detail.s3ObjectDetails.objectKey' };
    }
    if (typeof status !== 'string' || status === '') {
      return { invalid: 'detail.scanResultDetails.scanResultStatus' };
    }
    const object: ScanObject = {
      bucket,
      key,
      ...(typeof version === 'string' && version !== '' ? { version } : {}),
    };
    const finding = FINDINGS[status];
    if (finding === undefined) {
      const reasons = result['statusReasons'];
      const detailText = Array.isArray(reasons)
        ? reasons.filter((r): r is string => typeof r === 'string').join(', ')
        : '';
      return { object, failure: status, ...(detailText === '' ? {} : { detail: detailText }) };
    }
    const threats = Array.isArray(result['threats'])
      ? result['threats']
          .map((t) => this._recordOf(t)['name'])
          .filter((n): n is string => typeof n === 'string' && n !== '')
      : [];
    return { object, finding: { verdict: finding.verdict, threats } };
  }

  /** Throttling, timeouts and a storage that cannot be reached; the rest is `ScannerSystemError`. */
  protected errorClassOf(e: unknown): ScannerErrorClass | undefined {
    const name = this._fieldOf(e, 'name');
    const byName = typeof name === 'string' ? NAMES[name] : undefined;
    if (byName !== undefined) {
      return byName;
    }
    const status = this._statusOf(e);
    if (status !== undefined) {
      return STATUSES[status];
    }
    return this.isNetworkCode(this._fieldOf(e, 'code')) ? ScannerUnavailableError : undefined;
  }

  /**
   * Reports the `endpoint` to the transport policy of `@leyyo/core` (common-1660): off loopback it
   * is `https://`, unless the connection has an exception (`insecure`). Requests are signed
   * (SigV4), so the secret never travels; the content would. Without an endpoint the SDK goes to
   * AWS over https and nothing is reported.
   * @throws {DeveloperError} `leyyo.core.transport.refused`, `leyyo.core.transport.no-reason`.
   */
  private _checkTransport(): void {
    const { endpoint, insecure } = this.resolved();
    if (endpoint === undefined || endpoint.trim() === '') {
      return;
    }
    transportPolicy.check({
      kind: this.tech,
      name: this.name,
      address: endpoint,
      tls: /^https:/i.test(endpoint) ? 'verified' : 'none',
      hasCredentials: false,
      insecure,
      setting: 'SCANNER_AWS_ENDPOINT (https://), or SCANNER_AWS_INSECURE_REASON',
    });
  }

  /**
   * The client config: `.native(...)`, the options over it.
   * @throws {DeveloperError} `leyyo.scanner.aws.invalid-option`; `leyyo.cloud.aws.*`.
   */
  private _configOf(): S3ClientConfig {
    const options = this.resolved();
    this._timeoutOf();
    const { endpoint, region, forcePathStyle } = options;
    const credentials = awsCredentials.sdkProviderOf(options);
    return {
      ...(this.library as ScannerAwsNative | undefined),
      ...(endpoint === undefined || endpoint === '' ? {} : { endpoint }),
      ...(region === undefined ? {} : { region }),
      ...(forcePathStyle === undefined ? {} : { forcePathStyle }),
      ...(credentials === undefined ? {} : { credentials }),
    };
  }

  /**
   * The time limit of one call, `timeoutMs`; 30 s when missing, `0` for none.
   * @throws {DeveloperError} `leyyo.scanner.aws.invalid-option`.
   */
  private _timeoutOf(): number {
    const value = this.resolved().timeoutMs;
    if (value === undefined) {
      return DEFAULT_TIMEOUT_MS;
    }
    if (!Number.isInteger(value) || value < 0) {
      throw new DeveloperError(
        'leyyo.scanner.aws.invalid-option',
        'timeoutMs of an AWS scanner connection is a whole number of at least 0',
        {
          connection: this.name,
          driver: this.tech,
          option: 'timeoutMs',
          hint: 'timeoutMs is how long one call to S3 may take, in milliseconds; 0 turns the limit off.',
          fix: 'Give timeoutMs a whole number of at least 0, or leave it out for 30 seconds.',
        },
      );
    }
    return value;
  }

  /**
   * Runs one call of the SDK within `timeoutMs` (`dsr.10.3`): at the limit the call is aborted,
   * and the SDK's `AbortError` is `ScannerTimeoutError` (`errorClassOf`). Each call has its own
   * signal, so nothing waits on a settled call.
   */
  private _bounded<T>(call: (options: { abortSignal?: AbortSignal }) => Promise<T>): Promise<T> {
    const ms = this._timeoutOf();
    return ms === 0 ? call({}) : call({ abortSignal: AbortSignal.timeout(ms) });
  }

  /** A plain object's fields; an empty record for anything else. */
  private _recordOf(value: unknown): Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : {};
  }

  /** A field of an error object; `undefined` for anything else. */
  private _fieldOf(e: unknown, field: string): unknown {
    return typeof e === 'object' && e !== null ? (e as Record<string, unknown>)[field] : undefined;
  }

  /** The HTTP status of an SDK error. */
  private _statusOf(e: unknown): number | undefined {
    const metadata = this._fieldOf(e, '$metadata') as { httpStatusCode?: unknown } | undefined;
    const status = metadata?.httpStatusCode;
    return typeof status === 'number' ? status : undefined;
  }
}
