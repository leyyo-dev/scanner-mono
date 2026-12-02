/**
 * The Azure Blob Storage client and identity library of the driver, the only ones of the process,
 * for applications that need them: `import { azure, azureIdentity } from
 * '@leyyo/scanner-azure/sdk'`. Kept out of the main entry, so importing the driver loads no
 * library; the driver loads the storage client when its connection opens.
 */
export * as azure from '@azure/storage-blob';
export * as azureIdentity from '@azure/identity';
