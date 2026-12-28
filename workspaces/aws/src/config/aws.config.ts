import {
  Alias,
  Config,
  Field,
  Sealed,
  TransportInsecureConfig,
  type TransportInsecure,
} from '@leyyo/core';
import { awsCredentials, type AwsCredentialsOptions } from '@leyyo/cloud-aws';
import type { ScannerOptions } from '@leyyo/scanner';
import { FQN } from '../leyyo/namespace.ts';

/** The FQN of `ScannerAwsConfig`, its token in `.configure(...)`. */
export const SCANNER_AWS_CONFIG = FQN.of('ScannerAwsConfig');

/**
 * The options of an AWS scanner connection: the S3 bucket GuardDuty Malware Protection watches,
 * where S3 is reached, and the credentials of `@leyyo/cloud-aws` (keys, profile, role, web
 * identity). Without an endpoint the client takes AWS's own; without credentials, the SDK's default
 * chain (environment, profile, IRSA, instance role). The other options of the AWS SDK client go to
 * `.native(...)`.
 */
export interface ScannerAwsOptions extends ScannerOptions, AwsCredentialsOptions {
  /**
   * The bucket the connection watches: the health check asks S3 for it (`HeadBucket`). A
   * `scanObject` call names its own bucket in the object.
   */
  readonly bucket: string;
  /** Another address of the S3 API (a VPC endpoint, an S3-compatible storage in tests). */
  readonly endpoint?: string | undefined;
  /** Path-style addresses (`endpoint/bucket/key`); virtual-host style when missing. */
  readonly forcePathStyle?: boolean | undefined;
  /**
   * The exception from the transport policy of `@leyyo/core` (common-1660): off loopback an
   * `endpoint` is `https://`; an `http://` one (an S3-compatible storage) is reached only with
   * `insecure: { reason }` or from the trusted network of the deployment
   * (`TRANSPORT_TRUSTED_HOSTS`). Without an endpoint the SDK goes to AWS over https. The reason is
   * required in `staging` and `production`.
   */
  readonly insecure?: TransportInsecure | undefined;
  /** How long one call to S3 may take: 30 seconds when missing, `0` for no limit. */
  readonly timeoutMs?: number | undefined;
}

/**
 * The config of an AWS scanner connection, `SCANNER_AWS_*`, read only when a connection uses it
 * (`.configure(SCANNER_AWS_CONFIG)`); a connection named `uploads` reads `SCANNER_AWS_UPLOADS_*`.
 * The variables the AWS SDK reads itself are aliases: `AWS_REGION`, and `AWS_ENDPOINT_URL_S3` or
 * `AWS_ENDPOINT_URL`; the secrets have none. The credential fields come from `@leyyo/cloud-aws`
 * (`SCANNER_AWS_REGION`, `_ACCESS_KEY_ID`, `_SECRET_ACCESS_KEY`, `_SESSION_TOKEN`, `_PROFILE`,
 * `_ROLE_ARN`, `_ROLE_SESSION_NAME`, `_EXTERNAL_ID`, `_WEB_IDENTITY_TOKEN_FILE`), all sealed, the
 * keys secret. Only the timeout is a tuning field.
 */
@Config(SCANNER_AWS_CONFIG, { prefix: 'SCANNER_AWS', onDemand: true })
export class ScannerAwsConfig extends awsCredentials.fieldsOf(Object) implements ScannerAwsOptions {
  /** `SCANNER_AWS_BUCKET`: the bucket the connection watches. */
  @Field('leyyo.core.PlainText')
  @Sealed()
  bucket!: string;
  /** `SCANNER_AWS_ENDPOINT`, else `AWS_ENDPOINT_URL_S3` or `AWS_ENDPOINT_URL`: another endpoint. */
  @Field('leyyo.core.PlainText | undefined')
  @Alias('AWS_ENDPOINT_URL_S3', 'AWS_ENDPOINT_URL')
  @Sealed()
  endpoint: string | undefined;
  /** `SCANNER_AWS_FORCE_PATH_STYLE`: path-style addresses; virtual-host style when missing. */
  @Field('boolean | undefined')
  @Sealed()
  forcePathStyle: boolean | undefined;
  /** `SCANNER_AWS_INSECURE_REASON`: the exception from the transport policy, with its reason. */
  @Field(TransportInsecureConfig)
  @Sealed()
  insecure!: TransportInsecureConfig;
  /** `SCANNER_AWS_TIMEOUT_MS`: how long one call may take; 30 s when missing, `0` for no limit. */
  @Field('leyyo.core.Integer | undefined')
  timeoutMs: number | undefined;
  /**
   * `SCANNER_AWS_EAGER`: whether the connection opens at start; off when missing, so it opens on its first
   * scan. `SCANNER_EAGER` wins over it.
   */
  @Field('boolean | undefined')
  eager: boolean | undefined;
}
