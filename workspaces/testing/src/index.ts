// The shared tests of the scanner packages. They need Vitest, so they live in this test-only
// package (a dev dependency); the fakes that need no Vitest stay in `@leyyo/scanner/testing`.
import './leyyo/guard.ts';

export { scannerSuite, type ScannerSuiteTarget } from './suite.ts';
