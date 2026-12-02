import type * as ClientS3 from '@aws-sdk/client-s3';

/**
 * The AWS S3 SDK the driver uses, loaded when the first connection opens: an application whose
 * scanner never opens never loads it.
 */
interface S3Sdk {
  /** `@aws-sdk/client-s3`, imported on the first call; a failed import is tried again. */
  client(): Promise<typeof ClientS3>;
}

class S3SdkImpl implements S3Sdk {
  private _client: Promise<typeof ClientS3> | undefined;

  client(): Promise<typeof ClientS3> {
    this._client ??= import('@aws-sdk/client-s3').catch((e: unknown) => {
      this._client = undefined;
      throw e;
    });
    return this._client;
  }
}

/** The AWS S3 SDK the driver uses, loaded on its first use. */
export const s3Sdk: S3Sdk = new S3SdkImpl();
