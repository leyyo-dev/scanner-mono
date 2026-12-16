import type { BlobServiceClient, StoragePipelineOptions } from '@azure/storage-blob';
import { DeveloperError, transportPolicy, type HookSet } from '@leyyo/core';
import { azureCredentials } from '@leyyo/cloud-azure';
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
import {
  ScannerAzureConfig,
  type ScannerAzureConf,
  type ScannerAzureOptions,
} from './config/azure.config.ts';
import { blobSdk } from './blob-sdk.ts';

/**
 * The blob index tag Microsoft Defender for Storage malware scanning writes on every blob it
 * scanned (with `Malware Scanning scan time UTC`), unless index tags are turned off for the
 * account. Its values: `No threats found`, `Malicious`, `Error`, `Not scanned`
 * (https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning;
 * the key as in https://github.com/Azure/Microsoft-Defender-for-Cloud/blob/main/Labs/Modules/Module%2019%20-%20Defender%20for%20Storage.md).
 */
export const SCANNER_AZURE_RESULT_TAG = 'Malware Scanning scan result';

/**
 * The library's own options of `.native(...)`: the pipeline options of the client (retries,
 * proxy, user agent, ...). The account and its credential are the options'.
 */
export type ScannerAzureNative = StoragePipelineOptions;

/** The setup of `ScannerAzure`: `.configure(...)`, `.native(...)` with the client's pipeline options, `.attach()`. */
export class ScannerAzureSetup extends ScannerSetup<
  ScannerAzure,
  ScannerAzureOptions,
  ScannerAzureConf,
  ScannerAzureNative
> {}

/** How long one call to the account may take by default: 30 seconds, a ceiling for a tag read. */
const DEFAULT_TIMEOUT_MS = 30_000;

/** The finding of each verdict value of the tag, lower case; any other value is a `ScannerSystemError`. */
const FINDINGS: Readonly<Record<string, ScanFinding>> = {
  'no threats found': { verdict: 'clean', threats: [] },
  // The tag names no threat; the alert and the Event Grid event of Defender do.
  malicious: { verdict: 'infected', threats: [] },
};

/**
 * The Event Grid event of a malware scanning result of Defender for Storage:
 * `Microsoft.Security.MalwareScanningResult` (its `eventType` in the Event Grid schema, its `type`
 * in the CloudEvents schema), with `data.blobUri`, `data.scanResultType` and
 * `data.scanResultDetails.malwareNamesFound` / `notScannedReason`
 * (https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-storage-configure-malware-scan;
 * the CloudEvents form: https://learn.microsoft.com/en-us/azure/event-grid/cloud-event-schema).
 */
const EVENT_TYPE = 'Microsoft.Security.MalwareScanningResult';

/**
 * The event Event Grid sends to a webhook when a subscription is made, in the Event Grid schema
 * (https://learn.microsoft.com/en-us/azure/event-grid/end-point-validation-event-grid-events-schema).
 */
const VALIDATION_TYPE = 'Microsoft.EventGrid.SubscriptionValidationEvent';

/** Hosts whose blob URLs carry the account as their first path segment (Azurite, an IP). */
const PATH_STYLE_HOST =
  /^(localhost|127\.0\.0\.1|\[::1\]|\d+\.\d+\.\d+\.\d+|host\.docker\.internal)$/;

/** Error codes of the Blob service and names of the libraries with a class of their own. */
const NAMES: Readonly<Record<string, ScannerErrorClass>> = {
  ServerBusy: ScannerQuotaError, // the throttling of the storage account: busy, never down
  OperationTimedOut: ScannerTimeoutError,
  // Only the time limit of a call aborts it: the driver passes no other signal.
  AbortError: ScannerTimeoutError,
  REQUEST_SEND_ERROR: ScannerUnavailableError,
};

/** HTTP statuses of an answer whose error has no known code. */
const STATUSES: Readonly<Record<number, ScannerErrorClass>> = {
  429: ScannerQuotaError,
  503: ScannerQuotaError,
  504: ScannerTimeoutError,
};

/** Error codes of a blob (or a version of it) or a container that does not exist. */
const MISSING = new Set(['BlobNotFound', 'ContainerNotFound']);

/**
 * The verdicts of Microsoft Defender for Storage malware scanning, through `@azure/storage-blob`:
 * `ScannerAzure.configure(SCANNER_AZURE_CONFIG)` reads `SCANNER_AZURE_*`,
 * `.configure({ container, connectionString })` takes the options. It scans no content
 * (`canScan` is false): Defender scans a blob when it is written and writes the result as a blob
 * index tag, and `scanObject` reads it, `Malware Scanning scan result` (`getTags`, of the version
 * when given; the object's `bucket` is the container). `No threats found` is clean, `Malicious`
 * infected (the tag names no threat), no tag yet `pending`; any other value (`Error`,
 * `Not scanned`, ...) is `ScannerSystemError` with the value as `reason`, and a missing blob is
 * `ScannerSystemError` with `object-not-found`. Opening and the health check ask whether the
 * watched container exists. It also reads Defender's Event Grid event of a scan result
 * (`verdictOf`, `scanners.receive`), with the threat names the tag lacks; `validationOf` answers
 * the subscription validation of an Event Grid webhook. It fails closed: no failure gives `clean`.
 */
export class ScannerAzure extends ScannerBase<
  BlobServiceClient,
  ScannerAzureOptions,
  ScannerAzureConf
> {
  /**
   * The answer to Event Grid's subscription validation (`Microsoft.EventGrid.SubscriptionValidationEvent`,
   * Event Grid schema): `{ validationResponse: data.validationCode }`, which the application's
   * route sends back with 200 before any event arrives; `undefined` for any other body. Takes the
   * body as Event Grid sends it (an array of events, or its JSON), or one event. The CloudEvents
   * schema validates with an HTTP `OPTIONS` request instead (`WebHook-Allowed-Origin`), which the
   * route answers itself.
   */
  static validationOf(body: unknown): { validationResponse: string } | undefined {
    let given: unknown = body;
    if (typeof given === 'string') {
      try {
        given = JSON.parse(given) as unknown;
      } catch {
        return undefined;
      }
    }
    for (const event of Array.isArray(given) ? given : [given]) {
      const e = (typeof event === 'object' && event !== null ? event : {}) as {
        eventType?: unknown;
        data?: { validationCode?: unknown } | null;
      };
      const code = e.data?.validationCode;
      if (e.eventType === VALIDATION_TYPE && typeof code === 'string' && code !== '') {
        return { validationResponse: code };
      }
    }
    return undefined;
  }

  /** The setup of an Azure scanner connection. */
  static create(name?: string): ScannerAzureSetup {
    return new ScannerAzureSetup(
      name,
      (settings, n, library, hooks) => new ScannerAzure(n, settings, library, hooks),
      ScannerAzureConfig,
    );
  }

  protected constructor(
    name: string,
    settings: ScannerSettings<ScannerAzureOptions, ScannerAzureConf>,
    library: ScannerAzureNative | undefined,
    hooks: HookSet<ScannerHook> | undefined,
  ) {
    super('azure', name, settings, library, hooks);
  }

  /**
   * Creates the service client, from the `credential` of the code with the URL, else the
   * connection string, else a URL with a SAS as it is, else the URL with the Entra ID credentials
   * of `@leyyo/cloud-azure`, and checks the watched container.
   * @throws {DeveloperError} `leyyo.scanner.azure.missing-account`,
   * `leyyo.scanner.azure.repeated-credential`, `leyyo.scanner.azure.invalid-option`;
   * `leyyo.cloud.azure.*` when the Entra ID options don't fit together;
   * `leyyo.core.transport.refused` for an `http://` blob endpoint off loopback without an
   * exception, `leyyo.core.transport.no-reason` for an exception without a reason in `staging` or
   * `production`.
   */
  protected async open(): Promise<BlobServiceClient> {
    this._timeoutOf();
    const pipeline = (this.library as ScannerAzureNative | undefined) ?? {};
    const account = this._account();
    this._checkTransport(account);
    // The library loads with the first open, so importing the driver loads nothing.
    const { AnonymousCredential, BlobServiceClient } = await blobSdk.storage();
    let client: BlobServiceClient;
    if (account.connectionString !== undefined) {
      client = BlobServiceClient.fromConnectionString(account.connectionString, pipeline);
    } else {
      const { url, credential } = account;
      client = new BlobServiceClient(
        url,
        credential ??
          (this._hasSas(url)
            ? new AnonymousCredential()
            : azureCredentials.credentialOf(this.resolved())),
        pipeline,
      );
    }
    await this._checkContainer(client, 'connect');
    return client;
  }

  protected shut(): Promise<void> {
    return Promise.resolve();
  }

  protected check(native: BlobServiceClient): Promise<void> {
    return this._checkContainer(native, 'ping');
  }

  /**
   * The verdict Defender wrote on the blob.
   * @throws {ScannerSystemError} `object-not-found`, or the tag's value for a scan without a verdict.
   */
  protected override async inspectObject(
    native: BlobServiceClient,
    object: ScanObject,
  ): Promise<ScanFinding> {
    const blob = native.getContainerClient(object.bucket).getBlobClient(object.key);
    const client = object.version === undefined ? blob : blob.withVersion(object.version);
    let tags: Record<string, string>;
    try {
      tags = (await client.getTags(this._limit())).tags;
    } catch (e) {
      if (MISSING.has(String(this._fieldOf(e, 'code'))) || this._fieldOf(e, 'statusCode') === 404) {
        throw ScannerSystemError.from(e, {
          connection: this.name,
          driver: this.tech,
          op: 'scan-object',
          reason: 'object-not-found',
        });
      }
      throw e;
    }
    return this._findingOf(tags[SCANNER_AZURE_RESULT_TAG]);
  }

  /**
   * Defender's Event Grid event of a scan result (`EVENT_TYPE`), one event, in the Event Grid or the
   * CloudEvents schema: the container, the blob and its version (`versionid`) of `data.blobUri`,
   * `No threats found` clean, `Malicious` infected with `malwareNamesFound`, any other result a
   * failure with the result as reason and `notScannedReason` as detail. Results compared without
   * case.
   */
  protected override readEvent(event: object): EventFinding | undefined {
    const e = event as {
      eventType?: unknown;
      type?: unknown;
      specversion?: unknown;
      data?: unknown;
    };
    const type = e.specversion === undefined ? e.eventType : e.type;
    if (type !== EVENT_TYPE) {
      return undefined;
    }
    const data = this._recordOf(e.data);
    const object = this._objectOf(data['blobUri']);
    if (object === undefined) {
      return { invalid: 'data.blobUri' };
    }
    const result = data['scanResultType'];
    if (typeof result !== 'string' || result.trim() === '') {
      return { invalid: 'data.scanResultType' };
    }
    const details = this._recordOf(data['scanResultDetails']);
    const finding = FINDINGS[result.trim().toLowerCase()];
    if (finding === undefined) {
      const reason = details['notScannedReason'];
      return {
        object,
        failure: result,
        ...(typeof reason === 'string' && reason !== '' ? { detail: reason } : {}),
      };
    }
    const names = details['malwareNamesFound'];
    const threats = Array.isArray(names)
      ? names.filter((n): n is string => typeof n === 'string' && n !== '')
      : [];
    return { object, finding: { verdict: finding.verdict, threats } };
  }

  /** Throttling, timeouts and an account that cannot be reached; the rest is `ScannerSystemError`. */
  protected errorClassOf(e: unknown): ScannerErrorClass | undefined {
    const code = this._fieldOf(e, 'code');
    const name = this._fieldOf(e, 'name');
    const byName =
      (typeof code === 'string' ? NAMES[code] : undefined) ??
      (typeof name === 'string' ? NAMES[name] : undefined);
    if (byName !== undefined) {
      return byName;
    }
    const status = this._fieldOf(e, 'statusCode');
    if (typeof status === 'number') {
      return STATUSES[status];
    }
    return this.isNetworkCode(code) ? ScannerUnavailableError : undefined;
  }

  /**
   * The finding of a value of the tag: `pending` without one. Compared without case, as the
   * documents of Defender write it both ways.
   * @throws {ScannerSystemError} with the value as `reason` for a scan without a verdict.
   */
  private _findingOf(result: string | undefined): ScanFinding {
    if (result === undefined) {
      return { verdict: 'pending', threats: [] };
    }
    const finding = FINDINGS[result.trim().toLowerCase()];
    if (finding === undefined) {
      // Error, Not scanned (with its reason) or a value of a later release: never clean.
      throw new ScannerSystemError({
        connection: this.name,
        driver: this.tech,
        op: 'scan-object',
        reason: result,
      });
    }
    return finding;
  }

  /**
   * Whether the watched container exists.
   * @throws {ScannerSystemError} `container-not-found` when it does not.
   */
  private async _checkContainer(native: BlobServiceClient, op: string): Promise<void> {
    const container = this.resolved().container;
    if (!(await native.getContainerClient(container).exists(this._limit()))) {
      throw new ScannerSystemError({
        connection: this.name,
        driver: this.tech,
        op,
        reason: 'container-not-found',
      });
    }
  }

  /**
   * The time limit of one call (`dsr.10.3`): a signal that aborts it after `timeoutMs`; the
   * library's `AbortError` is `ScannerTimeoutError` (`errorClassOf`).
   */
  private _limit(): { abortSignal?: AbortSignal } {
    const ms = this._timeoutOf();
    return ms === 0 ? {} : { abortSignal: AbortSignal.timeout(ms) };
  }

  /**
   * `timeoutMs`; 30 s when missing, `0` for none.
   * @throws {DeveloperError} `leyyo.scanner.azure.invalid-option`.
   */
  private _timeoutOf(): number {
    const value = this.resolved().timeoutMs;
    if (value === undefined) {
      return DEFAULT_TIMEOUT_MS;
    }
    if (!Number.isInteger(value) || value < 0) {
      throw new DeveloperError(
        'leyyo.scanner.azure.invalid-option',
        'timeoutMs of an Azure scanner connection is a whole number of at least 0',
        {
          connection: this.name,
          driver: this.tech,
          option: 'timeoutMs',
          hint: 'timeoutMs is how long one call to the storage account may take, in milliseconds; 0 turns the limit off.',
          fix: 'Give timeoutMs a whole number of at least 0, or leave it out for 30 seconds.',
        },
      );
    }
    return value;
  }

  /**
   * The account of the options: a connection string, or a URL with its credential.
   * @throws {DeveloperError} `leyyo.scanner.azure.missing-account` without either;
   * `leyyo.scanner.azure.repeated-credential` with more than one way to authenticate.
   */
  private _account():
    | { connectionString: string; url?: undefined; credential?: undefined }
    | {
        connectionString?: undefined;
        url: string;
        credential: ScannerAzureOptions['credential'];
      } {
    const options = this.resolved();
    const { connectionString, url, credential } = options;
    const hasConnection = connectionString !== undefined && connectionString !== '';
    const hasUrl = url !== undefined && url !== '';
    const given = [
      credential === undefined ? undefined : 'credential',
      hasConnection ? 'connectionString' : undefined,
      // A url with a SAS is a way of its own; next to a connection string any url is a second one.
      hasUrl && (hasConnection || this._hasSas(url)) ? 'url' : undefined,
      azureCredentials.hasSource(options) ? 'entra-id' : undefined,
    ].filter((i) => i !== undefined);
    if (given.length > 1) {
      throw new DeveloperError(
        'leyyo.scanner.azure.repeated-credential',
        'An Azure scanner connection takes one way to authenticate',
        {
          connection: this.name,
          driver: this.tech,
          given,
          hint: 'The Blob client reaches the account one way: a connection string, or a URL with a SAS, with a credential of the code or with the Entra ID options; with more it would be unclear which one the calls use.',
          fix: `Keep one on the "${this.name}" connection: SCANNER_AZURE_CONNECTION_STRING alone, or SCANNER_AZURE_URL with a SAS, with credential in .configure(...), or with the Entra ID options (SCANNER_AZURE_CLIENT_SECRET, _CLIENT_CERTIFICATE_PATH, _FEDERATED_TOKEN_FILE, _MANAGED_IDENTITY_CLIENT_ID).`,
        },
      );
    }
    if (hasConnection) {
      return { connectionString };
    }
    if (url === undefined || url === '') {
      throw new DeveloperError(
        'leyyo.scanner.azure.missing-account',
        'An Azure scanner connection needs a connection string or the URL of its account',
        {
          connection: this.name,
          driver: this.tech,
          hint: 'The Blob client reaches the account either through a connection string or through its URL (with a SAS or a credential); the connection has neither.',
          fix: `Give the "${this.name}" connection one of them: SCANNER_AZURE_CONNECTION_STRING or SCANNER_AZURE_URL in the config (SCANNER_AZURE_<NAME>_* for a named connection), or .configure({ container, url }) in code with the Entra ID options or DefaultAzureCredential.`,
        },
      );
    }
    return { url, credential };
  }

  /**
   * The object of a blob URL: `https://<account>.blob.core.windows.net/<container>/<key>`, the
   * account as the first path segment on Azurite and other hosts given by address; the version of
   * `versionid`. `undefined` for a URL without a container and a key.
   */
  private _objectOf(blobUri: unknown): ScanObject | undefined {
    if (typeof blobUri !== 'string') {
      return undefined;
    }
    let url: URL;
    try {
      url = new URL(blobUri);
    } catch {
      return undefined;
    }
    const segments = url.pathname.split('/').slice(1);
    if (PATH_STYLE_HOST.test(url.hostname)) {
      segments.shift();
    }
    const [container, ...rest] = segments;
    const key = rest.join('/');
    if (container === undefined || container === '' || key === '') {
      return undefined;
    }
    const version = url.searchParams.get('versionid') ?? url.searchParams.get('versionId');
    try {
      return {
        bucket: decodeURIComponent(container),
        key: decodeURIComponent(key),
        ...(version === null || version === '' ? {} : { version }),
      };
    } catch {
      return undefined;
    }
  }

  /** A plain object's fields; an empty record for anything else. */
  private _recordOf(value: unknown): Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : {};
  }

  /**
   * Reports the account's blob endpoint to the transport policy of `@leyyo/core` (common-1660):
   * off loopback it is `https://`, unless the connection has an exception (`insecure`). A
   * connection string without an endpoint the driver can read is left to the Blob client.
   * @throws {DeveloperError} `leyyo.core.transport.refused`, `leyyo.core.transport.no-reason`.
   */
  private _checkTransport(account: {
    readonly connectionString?: string | undefined;
    readonly url?: string | undefined;
  }): void {
    const given =
      account.connectionString === undefined
        ? account.url
        : this._blobEndpointOf(account.connectionString);
    if (given === undefined || given.trim() === '') {
      return;
    }
    // The query of a URL is its SAS: never part of the report.
    const address = given.replace(/[?#].*$/, '');
    transportPolicy.check({
      kind: this.tech,
      name: this.name,
      address,
      tls: /^https:/i.test(address) ? 'verified' : 'none',
      hasCredentials: true,
      insecure: this.resolved().insecure,
      setting:
        'SCANNER_AZURE_URL or the connection string (https://, DefaultEndpointsProtocol=https), or SCANNER_AZURE_INSECURE_REASON',
    });
  }

  /**
   * The blob endpoint of a connection string: its `BlobEndpoint`, Azurite's for
   * `UseDevelopmentStorage=true`, else made of `DefaultEndpointsProtocol` (`https` when missing),
   * `AccountName` and `EndpointSuffix`; `undefined` without an account.
   */
  private _blobEndpointOf(connectionString: string): string | undefined {
    const parts = new Map<string, string>();
    for (const pair of connectionString.split(';')) {
      const at = pair.indexOf('=');
      if (at > 0) {
        parts.set(pair.slice(0, at).trim().toLowerCase(), pair.slice(at + 1).trim());
      }
    }
    const given = parts.get('blobendpoint');
    if (given !== undefined) {
      return given;
    }
    if (parts.get('usedevelopmentstorage')?.toLowerCase() === 'true') {
      return 'http://127.0.0.1:10000';
    }
    const account = parts.get('accountname');
    if (account === undefined) {
      return undefined;
    }
    const protocol = parts.get('defaultendpointsprotocol') ?? 'https';
    const suffix = parts.get('endpointsuffix') ?? 'core.windows.net';
    return `${protocol}://${account}.blob.${suffix}`;
  }

  /** Whether a URL carries a SAS (its `sig` parameter). */
  private _hasSas(url: string): boolean {
    try {
      return new URL(url).searchParams.has('sig');
    } catch {
      return false;
    }
  }

  /** A field of an error object; `undefined` for anything else. */
  private _fieldOf(e: unknown, field: string): unknown {
    return typeof e === 'object' && e !== null ? (e as Record<string, unknown>)[field] : undefined;
  }
}
