// A memory scanner for tests of code that scans; the shared tests of scanner drivers (they need
// Vitest) are in `@leyyo/scanner-testing`.
export {
  EICAR,
  EICAR_THREAT,
  SCANNER_MEMORY_EVENT,
  ScannerMemory,
  type ScannerMemoryEvent,
  ScannerMemorySetup,
  type ScannerMemoryStats,
} from './memory.ts';
