import './guard.ts';

export {
  SCANNER_AZURE_RESULT_TAG,
  ScannerAzure,
  ScannerAzureSetup,
  type ScannerAzureNative,
} from './azure.ts';
export {
  SCANNER_AZURE_CONFIG,
  ScannerAzureConfig,
  type ScannerAzureConf,
  type ScannerAzureOptions,
} from './config/azure.config.ts';
// The Azure Blob Storage client and identity library of the driver; applications import them from here.
export * as azure from '@azure/storage-blob';
export * as azureIdentity from '@azure/identity';
