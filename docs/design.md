# Design

Virus scanning for the Node.js services of the Leyyo platform: one API that scans bytes or a stream
and gives a verdict, over ClamAV's clamd first, in the same shape as the other leyyo connection
kinds (bucket, legacy, graphdb). Decided 2026-11-26.

## Connections

- A connection is named and set up the same way for every driver, by the leyyo `dsr` rule:
  `ScannerClamav.configure(SCANNER_CLAMAV_CONFIG)` reads `SCANNER_CLAMAV_*` at bootstrap (and opens on the first scan),
  `ScannerClamav.named('uploads').configure({ host, port })` takes the options. `.native(...)`
  takes what the driver lets through, `.optional()` lets the start go on without it, `.hook(...)`
  attaches a hook of the connection; `.attach()` is optional.
- The pool is `scanners` (`get`, `find`, `list`, `hook`), injected with `@InjectScanner`;
  `ScannerHost` reads every config at bootstrap, opens the eager connections there and any other on
  its first scan (sql-22, `dsr.3.8`), and closes what opened at shutdown. Scanners are data
  sources, not providers (`prv.6.1`): an application may have several, of several drivers.
- The base holds what every driver shares: the setup, the lifecycle, the state of optional
  connections, the health check, the metrics, the error mapping and `scan` itself. A driver only
  opens its client, pings and scans (`inspect`), and maps its library's errors.
- The transport policy of `@leyyo/core` (common-1660, 2026-12-03): every driver reports its
  connection to `transportPolicy.check` when it opens (on its first scan, or at start when it is
  eager): off loopback it needs verified TLS unless the connection has `insecure: { reason }`
  (`SCANNER_<DRIVER>_INSECURE_REASON`, sealed) or its host is in the trusted network
  (`TRANSPORT_TRUSTED_HOSTS`). No driver reads the environment for it. ClamAV reports `host:port`
  as `none` (clamd has no TLS), so a clamd off loopback needs the exception; Azure reports the
  account's blob endpoint (of `url`, or of the connection string: `BlobEndpoint`, else
  `DefaultEndpointsProtocol` and the account; Azurite is loopback), `http://` as `none`; AWS
  reports an `endpoint` when one is given (`http://` as `none`), nothing for AWS's own https
  endpoint. The kinds are the drivers' `tech` (`clamav`, `azure`, `aws`).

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
  event (`verdictOf`, `scanners.receive`; "Verdicts as events" below).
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

## Verdicts as events (2026-11-26, scanner-85)

Both services also send the verdict as an event, with the threat names the tags lack: GuardDuty an
EventBridge event (`source` `aws.guardduty`, `detail-type` `GuardDuty Malware Protection Object Scan
Result`), Defender an Event Grid event (`Microsoft.Security.MalwareScanningResult`, in the Event
Grid or the CloudEvents schema). Leyyo parses and dispatches them; it has no transport and no
store.

- **One method per connection.** A driver implements `readEvent(event)` (optional, like
  `inspect`); `canReadEvents` tells whether it does. `verdictOf(event)` takes one event as an
  object or as its JSON (the body of an SQS message, of an HTTP request; parsed once) and answers
  an `ObjectVerdict { object, engine, result? | error? }`, or `undefined` for anything that is not
  the verdict event of its service, so a transport that carries other events too just skips them.
- **A scan without a verdict is an answer, not a throw.** `UNSUPPORTED`, `ACCESS_DENIED`, `FAILED`,
  `Not scanned`, `Error` and any unknown value give `error`: a `ScannerSystemError` with `op:
'event'`, the service's value as `reason` and its explanation (`statusReasons`,
  `notScannedReason`) as `detail`. Thrown, a queue would deliver the event again and again; it is
  never clean either way. Events are never `pending`: they come when a scan ended.
- **A malformed verdict event throws.** An event with the type of the verdict event but without
  its object or its result is `DeveloperError` `leyyo.scanner.invalid-event`: an envelope left
  around it or a transform of the rule, a mistake of the wiring, never clean. An array is
  `leyyo.scanner.event-array`: an Event Grid delivery holds several events, and silently answering
  `undefined` for it would drop all of them; the route loops over it.
- **The pool dispatches.** `scanners.receive(event)` asks the connections that read events in the
  order they were attached (the first that knows the event wins), then awaits every listener of
  `scanners.onVerdict(listener)`, one after the other; a listener that fails makes `receive`
  reject, so the transport retries (listeners must be idempotent). No connection that reads events
  is `leyyo.scanner.none-for-events`.
- **Why no transport and no store.** The ways to get the events are many (SQS, a Lambda target,
  an HTTP route behind API Gateway, Event Grid webhooks with Entra ID, Service Bus, Event Hubs) and
  each belongs to the application's own stack (its queue library, its HTTP server, its auth). A
  store of verdicts would need a database the scanner does not own and a policy of how long to
  keep them. The application wires the transport in a few lines (the READMEs of the drivers show
  SQS and an Event Grid route) and keeps the verdicts where its uploads live. Event Grid's
  subscription handshake is the one piece of a route that is the same everywhere, so
  `ScannerAzure.validationOf(body)` gives its answer.
- **Fields.** GuardDuty: `detail.s3ObjectDetails` (`bucketName`, `objectKey`, `versionId`),
  `detail.scanResultDetails` (`scanResultStatus`, `threats[].name`, `statusReasons`), from
  https://docs.aws.amazon.com/guardduty/latest/ug/monitor-with-eventbridge-s3-malware-protection.html.
  Defender: `data.blobUri` (container, key and `versionid`; Azurite's URLs carry the account first),
  `data.scanResultType`, `data.scanResultDetails.malwareNamesFound` / `notScannedReason`, from
  https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-storage-configure-malware-scan;
  the CloudEvents form (`type` for `eventType`) from
  https://learn.microsoft.com/en-us/azure/event-grid/cloud-event-schema.

## Metrics and health

`scanner_scans_total{connection, result}` (`clean`, `infected`, `pending`, `error`) and
`scanner_scan_duration_seconds{connection}` through `metricFactory`; a non-critical check
`scanner-<name>` (`ping()`) through `healthChecks`. Threat names and content never go into labels,
logs or errors.

## A connection attached after `ScannerHost.connect` ran (2026-12-23, record-39)

- A connection attached after `ScannerHost.connect` ran (decided by proposal 2026-12-23, by the
  session that works the todo, not by the user yet; record-39 of leyyo/common-mono; the same design
  as `CacheHost` of cache-mono and `SearchHost` of search-mono): the host opens what is attached
  late, instead of the application declaring `before: [ScannerHost]` on its hook (which works, and
  stays allowed). Before, such a connection was never registered with `connections`, had no health
  check, was never opened when eager, and its first scan failed as unavailable. The pool tells the
  host of every attach through the pool's own watch, `scanners.$leyyo.watch` (`createAttachWatch` of
  `@leyyo/core` 2.0.269, the floor of `@leyyo/scanner` since; the host watches from the moment it
  took its list until its shutdown hook). The host registers it with `connections` in the attach
  itself, so its first scan opens it (one shared open) whichever hook uses it first, and gives it
  its health check, `scanner-<name>`; reading its config and `connections.start` (the open of an
  eager one) run in the background. `ScannerHost.connectLate`, a hook of `ready` and of `verify`
  (after every ready hook), waits for them and throws the first failure, so a wrong config or an
  eager required one that cannot open fails the start with its own error, never silently. After
  `verify` nothing waits: the failure is logged as an error (`A scanner connection attached after
the start failed`) and the scan fails with it; the next one tries again. The shutdown hook closes
  everything attached, late ones included, and ends the watch: one attached after it is not opened.
  Not covered: a host that is itself first loaded inside a hook (a plain `import()` with no static
  import of `@leyyo/scanner` anywhere) has no bootstrap hook in that start, so nothing watches.
  Known limit, kept on purpose (record-39): a connection attached while the application runs gets no
  decorated classes; what the start binds to the connections it finds is not bound again. Tests:
  scanner-t126 … scanner-t128 (`workspaces/base/test/late-attach.test.ts`, on the fake driver).
