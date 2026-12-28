import './leyyo/guard.ts';

export {
  SCANNER_CLAMAV_CONFIG,
  SCANNER_CLAMAV_DEFAULT_PORT,
  ScannerClamavConfig,
  type ScannerClamavOptions,
} from './config/clamav.config.ts';
export { ScannerClamav, ScannerClamavSetup } from './clamav.ts';
export { ClamdClient, type ClamdClientOptions, type ScannerClamavNative } from './clamd-client.ts';
