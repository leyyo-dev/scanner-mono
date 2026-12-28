import type { TokenCredential } from '@azure/identity';
import type { AnonymousCredential, StorageSharedKeyCredential } from '@azure/storage-blob';
import {
  Config,
  Field,
  Sealed,
  Secret,
  TransportInsecureConfig,
  type TransportInsecure,
} from '@leyyo/core';
import { azureCredentials, type AzureCredentialsOptions } from '@leyyo/cloud-azure';
import type { ScannerOptions } from '@leyyo/scanner';
import { FQN } from '../leyyo/namespace.ts';

/** The FQN of `ScannerAzureConfig`, its token in `.configure(...)`. */
export const SCANNER_AZURE_CONFIG = FQN.of('ScannerAzureConfig');

/**
 * The options of an Azure scanner connection as its config carries them: the container Defender
 * for Storage watches and the storage account, by a connection string, or by the blob endpoint with
 * a SAS or the Entra ID credentials of `@leyyo/cloud-azure`. A credential object comes only from
 * code (`ScannerAzureOptions`).
 */
export interface ScannerAzureConf extends ScannerOptions, AzureCredentialsOptions {
  /**
   * The container the connection watches: the health check asks whether it exists. A `scanObject`
   * call names its own container in the object's `bucket`.
   */
  readonly container: string;
  /**
   * The connection string of the account (`DefaultEndpointsProtocol=...;AccountName=...;AccountKey=...`,
   * one with a SAS, or Azurite's `UseDevelopmentStorage=true`). With it, `url`, `credential` and the
   * Entra ID options stay empty: two ways to the account are a `DeveloperError` at open.
   */
  readonly connectionString?: string | undefined;
  /**
   * The blob endpoint of the account, `https://<account>.blob.core.windows.net`, instead of a
   * connection string: with a SAS in it, or with `credential` or the Entra ID options.
   */
  readonly url?: string | undefined;
  /** How long one call to the account may take: 30 seconds when missing, `0` for no limit. */
  readonly timeoutMs?: number | undefined;
  /**
   * The exception from the transport policy of `@leyyo/core` (common-1660): off loopback the
   * account's blob endpoint (of `url`, or of the connection string: its `BlobEndpoint`, else
   * `DefaultEndpointsProtocol`) is `https://`; an `http://` one is reached only with
   * `insecure: { reason }` or from the trusted network of the deployment
   * (`TRANSPORT_TRUSTED_HOSTS`). Azurite on loopback needs none. The reason is required in
   * `staging` and `production`.
   */
  readonly insecure?: TransportInsecure | undefined;
}

/** The options of an Azure scanner connection: those of the config and a credential object. */
export interface ScannerAzureOptions extends ScannerAzureConf {
  /**
   * The credential of `url`: the account key, a token credential of `@azure/identity` or
   * anonymous. Without it a `url` with a SAS is used as it is, any other `url` with the Entra ID
   * options of `@leyyo/cloud-azure` (`DefaultAzureCredential` without a source).
   */
  readonly credential?:
    StorageSharedKeyCredential | TokenCredential | AnonymousCredential | undefined;
}

/**
 * The config of an Azure scanner connection, `SCANNER_AZURE_*`, read only when a connection uses it
 * (`.configure(SCANNER_AZURE_CONFIG)`); a connection named `uploads` reads `SCANNER_AZURE_UPLOADS_*`.
 * The Azure library reads no environment variable of its own and the account fields are secrets,
 * so there are no aliases. The Entra ID fields come from `@leyyo/cloud-azure` (`_TENANT_ID`,
 * `_CLIENT_ID`, `_CLIENT_SECRET`, `_CLIENT_CERTIFICATE_PATH`, `_CLIENT_CERTIFICATE_PASSWORD`,
 * `_FEDERATED_TOKEN_FILE`, `_MANAGED_IDENTITY_CLIENT_ID`, `_AUTHORITY_HOST`). Every field is sealed
 * but the timeout, a tuning field.
 */
@Config(SCANNER_AZURE_CONFIG, { prefix: 'SCANNER_AZURE', onDemand: true })
export class ScannerAzureConfig
  extends azureCredentials.fieldsOf(Object)
  implements ScannerAzureConf
{
  /** `SCANNER_AZURE_CONTAINER`: the container the connection watches. */
  @Field('leyyo.core.PlainText')
  @Sealed()
  container!: string;
  /** `SCANNER_AZURE_CONNECTION_STRING`: the connection string of the account. */
  @Field('leyyo.core.PlainText | undefined')
  @Secret()
  @Sealed()
  connectionString: string | undefined;
  /** `SCANNER_AZURE_URL`: the blob endpoint, instead of a connection string; it may hold a SAS. */
  @Field('leyyo.core.PlainText | undefined')
  @Secret()
  @Sealed()
  url: string | undefined;
  /** `SCANNER_AZURE_INSECURE_REASON`: the exception from the transport policy, with its reason. */
  @Field(TransportInsecureConfig)
  @Sealed()
  insecure!: TransportInsecureConfig;
  /** `SCANNER_AZURE_TIMEOUT_MS`: how long one call may take; 30 s when missing, `0` for no limit. */
  @Field('leyyo.core.Integer | undefined')
  timeoutMs: number | undefined;
  /**
   * `SCANNER_AZURE_EAGER`: whether the connection opens at start; off when missing, so it opens on its first
   * scan. `SCANNER_EAGER` wins over it.
   */
  @Field('boolean | undefined')
  eager: boolean | undefined;
}
