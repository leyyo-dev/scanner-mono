import {
  AnonymousCredential,
  BlobServiceClient,
  type StoragePipelineOptions,
} from '@azure/storage-blob';
import { DeveloperError, type HookSet } from '@leyyo/core';
import { azureCredentials } from '@leyyo/cloud-azure';
import {
  ScannerBase,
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
 * watched container exists. It fails closed: no failure gives `clean`.
 */
export class ScannerAzure extends ScannerBase<
  BlobServiceClient,
  ScannerAzureOptions,
  ScannerAzureConf
> {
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
   * `leyyo.cloud.azure.*` when the Entra ID options don't fit together.
   */
  protected async open(): Promise<BlobServiceClient> {
    this._timeoutOf();
    const pipeline = (this.library as ScannerAzureNative | undefined) ?? {};
    const account = this._account();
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
          op: 'scan-object',
          reason: 'object-not-found',
        });
      }
      throw e;
    }
    return this._findingOf(tags[SCANNER_AZURE_RESULT_TAG]);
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
      throw new ScannerSystemError({ connection: this.name, op: 'scan-object', reason: result });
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
      throw new ScannerSystemError({ connection: this.name, op, reason: 'container-not-found' });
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
    const given = [
      credential === undefined ? undefined : 'credential',
      hasConnection ? 'connectionString' : undefined,
      !hasConnection && url !== undefined && this._hasSas(url) ? 'sas' : undefined,
      azureCredentials.hasSource(options) ? 'entra-id' : undefined,
    ].filter((i) => i !== undefined);
    if (given.length > 1) {
      throw new DeveloperError(
        'leyyo.scanner.azure.repeated-credential',
        'An Azure scanner connection takes one way to authenticate',
        {
          connection: this.name,
          given,
          hint: 'The Blob client authenticates one way: a credential of the code, a connection string, a SAS in the URL or the Entra ID options; with more it would be unclear which one the calls use.',
          fix: `Keep one on the "${this.name}" connection: credential in .configure(...), SCANNER_AZURE_CONNECTION_STRING, a SCANNER_AZURE_URL with a SAS, or the Entra ID options (SCANNER_AZURE_CLIENT_SECRET, _CLIENT_CERTIFICATE_PATH, _FEDERATED_TOKEN_FILE, _MANAGED_IDENTITY_CLIENT_ID).`,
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
          hint: 'The Blob client reaches the account either through a connection string or through its URL (with a SAS or a credential); the connection has neither.',
          fix: `Give the "${this.name}" connection one of them: SCANNER_AZURE_CONNECTION_STRING or SCANNER_AZURE_URL in the config (SCANNER_AZURE_<NAME>_* for a named connection), or .configure({ container, url }) in code with the Entra ID options or DefaultAzureCredential.`,
        },
      );
    }
    return { url, credential };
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
