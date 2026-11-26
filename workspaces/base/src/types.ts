import type { ScanVerdict } from './scan-verdict.ts';

/**
 * What a scanner scans: the bytes at once, or a stream of byte chunks (a Node.js `Readable` of
 * bytes is an `AsyncIterable<Uint8Array>`, so a file stream or an upload goes as it is). A stream
 * is read once, so it goes to one connection only (`scanners.scan`).
 */
export type ScanSource = Uint8Array | AsyncIterable<Uint8Array>;

/**
 * The result of a scan. Only a scan that ended gives one: every failure throws, so a result is
 * never `clean` by default (fail closed).
 */
export interface ScanResult {
  /** `infected` when any connection that scanned found a threat, else `clean`. */
  readonly verdict: ScanVerdict;
  /** The names of the threats found (`Eicar-Test-Signature`), once each; empty when clean. */
  readonly threats: readonly string[];
  /** The names of the connections that scanned the content, in the order they were attached. */
  readonly engines: readonly string[];
}

/** What a driver found in one scan; the base turns it into a `ScanResult`. */
export interface ScanFinding {
  /** The driver's verdict. */
  readonly verdict: ScanVerdict;
  /** The threats the driver named; at least one when infected. */
  readonly threats: readonly string[];
}
