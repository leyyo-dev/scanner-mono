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

## Stored objects (2026-11-26, scanner-42)

Scanning services of the clouds (GuardDuty Malware Protection for S3, Defender for Storage) take no
content: they scan an object in their own storage when it is written and keep the verdict as a tag
of the object or send it as an event. `scan(source)` cannot speak to them, so the base has a second
operation, `scanObject({ bucket, key, version? }, { waitMs, pollMs })`, that reads the verdict a
scanner has for a stored object.

- **A third verdict, `pending`.** The service has not finished, or has not seen the object (no tag
  yet). Only `scanObject` gives it; a driver answering `pending` to `scan` is a
  `ScannerSystemError` (a scan of content always ends with a verdict). `pending` is never clean:
  `@IsVirusFree` fails it (`#pending`).
- **Waiting.** `waitMs` (0 by default: one look) keeps looking every `pollMs` (1 s) while the answer
  is `pending`, then answers what it has. Waiting with a time limit was chosen over an event-only
  API because a request that uploads a small file can wait a few seconds; a long wait belongs in a
  job of the application, which calls `scanObject` again or takes the verdict from the service's
  event (a later step of the cloud drivers, todo scanner-85).
- **What a driver supports.** `inspect` (content) and `inspectObject` (objects) are both optional in
  `ScannerBase`; a driver implements one or both, `canScan` and `canScanObject` tell which, and a
  call of the other is the developer error `leyyo.scanner.unsupported`. ClamAV scans content only;
  the cloud drivers (AWS, Azure) scan objects only; the memory scanner does both.
- **The pool.** `scanners.scan` uses the connections that scan content, `scanners.scanObject` those
  that scan objects (`leyyo.scanner.none-for-content` / `none-for-objects` when there is none) and
  merges `infected` over `pending` over `clean`.
- **Objects are the storage's own names.** `bucket` is the bucket or container as the storage names
  it, not a leyyo bucket connection: the scanner knows nothing of `@leyyo/bucket` and its prefixes.

## The validator

`IsVirusFree` checks a field that holds a `ScanResult`, so a DTO can say that its file was scanned
and is clean. It runs on empty values (`runOnEmpty`): a missing result is `not-scanned`, never a
pass, and `pending` fails as `#pending`. A result counts only with a known verdict, string threats and at least one engine.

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

## AWS: GuardDuty Malware Protection for S3 (2026-11-26, scanner-43)

- `@leyyo/scanner-aws` reads the S3 object tag `GuardDutyMalwareScanStatus` that GuardDuty writes
  after a scan when tagging is on for the protection plan (`GetObjectTagging`, `VersionId` when the
  object names a version). `NO_THREATS_FOUND` is clean; `THREATS_FOUND` infected with no threat
  names (the tag has none; the GuardDuty finding does); no tag `pending`. `UNSUPPORTED`,
  `ACCESS_DENIED`, `FAILED` and any value a later release adds are `ScannerSystemError` with the
  value as `reason`: a skipped scan is never clean. Values from
  https://docs.aws.amazon.com/guardduty/latest/ug/monitoring-malware-protection-s3-scans-gdu.html.
- A missing object (`NoSuchKey`, `NoSuchVersion`, a 404) is `ScannerSystemError` `object-not-found`,
  never `pending`: waiting for a scan of an object that is not there would only end in a timeout.
- Opening and the health check send `HeadBucket` for the watched `bucket` of the options; the
  bucket of a call is the object's. Credentials, region and endpoint as `@leyyo/bucket-aws`: the
  fields of `@leyyo/cloud-aws`, `AWS_REGION` and `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL` as
  aliases, the SDK's default chain without keys.
- Throttling (`SlowDown`, `Throttling*`, `TooManyRequestsException`, 429, 503) is
  `ScannerQuotaError`, the first use of that class; timeouts (`RequestTimeout`, 504, the abort at
  `timeoutMs`, 30 s) `ScannerTimeoutError`; Node's network codes `ScannerUnavailableError`;
  everything else, the refusals of IAM too, `ScannerSystemError` (the base has no class for an
  authentication failure, and adding one for two drivers was not worth it).

## Azure: Defender for Storage malware scanning (2026-11-26, scanner-43)

- `@leyyo/scanner-azure` reads the blob index tag `Malware Scanning scan result` (Defender also
  writes `Malware Scanning scan time UTC`) with `getTags`, of the version when given; the object's
  `bucket` is the container. `No threats found` is clean, `Malicious` infected without names, no
  tag `pending`; `Error`, `Not scanned` and any other value `ScannerSystemError` with the value as
  `reason`. The values are compared without case (Microsoft's docs write them both ways), the key
  as Defender writes it (tag keys are case-sensitive); values from
  https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning.
- A missing blob, version or container is `ScannerSystemError` `object-not-found`. Opening and the
  health check ask whether the watched `container` exists.
- The account as `@leyyo/bucket-azure`: a connection string, or `url` with a SAS, a credential of
  the code or the Entra ID fields of `@leyyo/cloud-azure`; one source only. `ServerBusy`, 429 and
  503 are `ScannerQuotaError`; `OperationTimedOut`, 504 and the abort at `timeoutMs` (30 s)
  `ScannerTimeoutError`; `REQUEST_SEND_ERROR` and Node's network codes `ScannerUnavailableError`.
- Index tags are not tamper-proof: whoever may write tags may write a clean verdict. Microsoft says
  so too; an application that needs more takes the alert or the Event Grid event.

## Verdicts as events, later

Both services also send the verdict as an event (EventBridge `GuardDuty Malware Protection Object
Scan Result`, Event Grid `Microsoft.Security.MalwareScanningResult`), with the threat names the tags
lack. Reading the tag needs only the storage's own client and fits `scanObject` as it is; an event
needs a consumer (a queue, a webhook) and a place to keep verdicts until someone asks, which is a
design of its own (todo scanner-85).

## Metrics and health

`scanner_scans_total{connection, result}` (`clean`, `infected`, `error`) and
`scanner_scan_duration_seconds{connection}` through `metricFactory`; a non-critical check
`scanner-<name>` (`ping()`) through `healthChecks`. Threat names and content never go into labels,
logs or errors.
