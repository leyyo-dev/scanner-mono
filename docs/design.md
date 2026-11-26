# Design

Virus scanning for the Node.js services of the Leyyo platform: one API that scans bytes or a stream
and gives a verdict, over ClamAV's clamd first, in the same shape as the other leyyo connection
kinds (bucket, legacy, graphdb). Decided 2026-11-26.

## Connections

- A connection is named and set up the same way for every driver, by the leyyo `dsr` rule:
  `ScannerClamav.configure(SCANNER_CLAMAV_CONFIG)` reads `SCANNER_CLAMAV_*` at bootstrap,
  `ScannerClamav.named('uploads').configure({ host, port })` takes the options. `.native(...)`
  takes what the driver lets through, `.optional()` lets the start go on without it, `.hook(...)`
  attaches a hook of the connection; `.attach()` is optional.
- The pool is `scanners` (`get`, `find`, `list`, `hook`), injected with `@InjectScanner`;
  `ScannerHost` opens every connection at bootstrap and closes it at shutdown. Scanners are data
  sources, not providers (`prv.6.1`): an application may have several, of several drivers.
- The base holds what every driver shares: the setup, the lifecycle, the state of optional
  connections, the health check, the metrics, the error mapping and `scan` itself. A driver only
  opens its client, pings and scans (`inspect`), and maps its library's errors.

## Scanning

- `scan(source)` takes `Uint8Array` (a `Buffer`) or `AsyncIterable<Uint8Array>` (a `Readable` of
  bytes), so a large upload is scanned while it is read, never held in memory by the driver.
- It answers `{ verdict, threats, engines }`: `ScanVerdict` is a literal (`clean`, `infected`),
  `threats` the names the scanner gave, `engines` the connections that scanned.
- **Fail closed.** Every failure throws; no code path answers `clean` without a scanner's verdict:
  an unknown verdict is `ScannerSystemError`, threats under `clean` make it `infected`, a scan of a
  closed connection is `ScannerUnavailableError`, the content too large for the scanner is
  `ScanTooLargeError` (413), never a pass.
- The caller's stream is the caller's: its error comes back as it is, never mapped to a scanner
  error, and never marks the connection down. A chunk that is not bytes is a `DeveloperError`.
- `scanners.scan(source)` asks every attached connection at once (several engines, or a primary
  and a second opinion) and merges: `infected` when any found a threat, the threats united, every
  engine listed. One failing fails the scan. A stream can be read once, so a stream with more than
  one connection is a `DeveloperError`; no connection at all is one too.

## The validator

`IsVirusFree` checks a field that holds a `ScanResult`, so a DTO can say that its file was scanned
and is clean. It runs on empty values (`runOnEmpty`): a missing result is `not-scanned`, never a
pass. A result counts only with a known verdict, string threats and at least one engine.

## Errors and limits

By `dsr.10`: `ScannerUnavailableError` (503) only for a scanner that cannot be reached, the one
class that marks an optional connection down; `ScannerTimeoutError` (504); `ScannerQuotaError`
(429) for scanners that throttle (scanning services); `ScanTooLargeError` (413,
`ContentTooLargeError` of the core); `ScannerSystemError` for the rest. Every driver has a default
time limit (`timeoutMs`, a tuning field, `0` turns it off).

## ClamAV

- `@leyyo/scanner-clamav` speaks clamd's TCP protocol with `node:net` only: no library, so nothing
  to keep up to date but the protocol, which has been stable for years.
- One TCP connection per scan, `zINSTREAM` with chunks of `[4-byte big-endian length][bytes]` of at
  most `chunkBytes` (64 KiB), ended by a chunk of length 0; `stream: OK` is clean,
  `stream: <name> FOUND` infected. A session (`IDSESSION`) would save a connect per scan but holds
  a clamd thread; one connection per scan is simpler and lets clamd queue.
- Opening and the health check send `zPING`. The host and the port are sealed; `timeoutMs`
  (clamd's `ReadTimeout`, 120 s) and `chunkBytes` are tuning fields.
- A connection dropped after the connect, before an answer, is `ScannerSystemError`, not
  unavailable: clamd closes the connection when the content passes `StreamMaxLength`, and its
  answer may be lost to the reset, so such a drop must not mark the connection down. A clamd that
  is really gone refuses the next connect.

## Metrics and health

`scanner_scans_total{connection, result}` (`clean`, `infected`, `error`) and
`scanner_scan_duration_seconds{connection}` through `metricFactory`; a non-critical check
`scanner-<name>` (`ping()`) through `healthChecks`. Threat names and content never go into labels,
logs or errors.
