import './leyyo/guard.ts';
import './literals.ts';

export {
  SCANNER_DEFAULT_NAME,
  ScannerBase,
  type ScannerBaseLeyyo,
  type ScannerErrorClass,
  type ScannerOptions,
  type ScannerSettings,
} from './base.ts';
export { SCANNER_CONFIG, ScannerConfig } from './config/scanner.config.ts';
export { ScanTooLargeError } from './scan-too-large.error.ts';
export { ScannerQuotaError } from './scanner-quota.error.ts';
export { ScannerSystemError } from './scanner-system.error.ts';
export { ScannerTimeoutError } from './scanner-timeout.error.ts';
export { ScannerUnavailableError } from './scanner-unavailable.error.ts';
export type {
  EventFinding,
  ObjectVerdict,
  ScanFinding,
  ScanObject,
  ScanObjectOptions,
  ScanResult,
  ScanSource,
} from './types.ts';
export { ScanVerdictItems, type ScanVerdict } from './scan-verdict.ts';
export { ScannerHost } from './host.ts';
export type { ScannerHook } from './hooks.ts';
export { InjectScanner } from './inject.ts';
export { scannerMetrics, type ScannerMetrics, type ScanOutcome } from './metrics.ts';
export {
  scanners,
  type ScannerBaseClass,
  type ScannerPool,
  type ScannerVerdictListener,
} from './pool.ts';
export { ScannerSetup, type ScannerFactory, type ScannerSetupLeyyo } from './setup.ts';
export { IsVirusFree } from './rules.ts';
