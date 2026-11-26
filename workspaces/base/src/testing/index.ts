// A memory scanner for tests of code that scans, and the shared tests of scanner drivers (the
// suite needs Vitest).
export {
  EICAR,
  EICAR_THREAT,
  SCANNER_MEMORY_EVENT,
  ScannerMemory,
  type ScannerMemoryEvent,
  ScannerMemorySetup,
  type ScannerMemoryStats,
} from './memory.ts';
export { scannerSuite, type ScannerSuiteTarget } from './suite.ts';
