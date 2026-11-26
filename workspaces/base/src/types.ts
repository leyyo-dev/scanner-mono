import type { ScanVerdict } from './scan-verdict.ts';

/**
 * What a scanner scans: the bytes at once, or a stream of byte chunks (a Node.js `Readable` of
 * bytes is an `AsyncIterable<Uint8Array>`, so a file stream or an upload goes as it is). A stream
 * is read once, so it goes to one connection only (`scanners.scan`).
 */
export type ScanSource = Uint8Array | AsyncIterable<Uint8Array>;

/**
 * An object in a storage that a scanning service watches (an S3 bucket, an Azure container): the
 * scanner reads its verdict for the object instead of taking the content (`scanObject`).
 */
export interface ScanObject {
  /** The bucket or container of the storage, as the storage names it. */
  readonly bucket: string;
  /** The key of the object in it. */
  readonly key: string;
  /** The version of the object, for a storage that keeps versions; the latest when missing. */
  readonly version?: string | undefined;
}

/** How `scanObject` waits for a verdict. */
export interface ScanObjectOptions {
  /**
   * How long to wait for a verdict while the scanner answers `pending`, in milliseconds; `0` (the
   * default) looks once.
   */
  readonly waitMs?: number | undefined;
  /** How long to wait between two looks, in milliseconds; 1000 by default. */
  readonly pollMs?: number | undefined;
}

/**
 * The result of a scan. Only a scan that ended gives one: every failure throws, so a result is
 * never `clean` by default (fail closed).
 */
export interface ScanResult {
  /**
   * `infected` when any connection that scanned found a threat; else `pending` when one of them
   * has no verdict yet (only `scanObject`); else `clean`.
   */
  readonly verdict: ScanVerdict;
  /** The names of the threats found (`Eicar-Test-Signature`), once each; empty when clean. */
  readonly threats: readonly string[];
  /** The names of the connections that scanned the content, in the order they were attached. */
  readonly engines: readonly string[];
}

/** What a driver found in one scan; the base turns it into a `ScanResult`. */
export interface ScanFinding {
  /** The driver's verdict; `pending` only from `inspectObject`. */
  readonly verdict: ScanVerdict;
  /** The threats the driver named; at least one when infected. */
  readonly threats: readonly string[];
}
