import type * as StorageBlob from '@azure/storage-blob';

/**
 * The Azure Blob Storage library the driver uses, loaded when the first connection opens: an
 * application whose scanner never opens never loads it.
 */
interface BlobSdk {
  /** `@azure/storage-blob`, imported on the first call; a failed import is tried again. */
  storage(): Promise<typeof StorageBlob>;
}

class BlobSdkImpl implements BlobSdk {
  private _storage: Promise<typeof StorageBlob> | undefined;

  storage(): Promise<typeof StorageBlob> {
    this._storage ??= import('@azure/storage-blob').catch((e: unknown) => {
      this._storage = undefined;
      throw e;
    });
    return this._storage;
  }
}

/** The Azure Blob Storage library the driver uses, loaded on its first use. */
export const blobSdk: BlobSdk = new BlobSdkImpl();
