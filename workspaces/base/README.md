<!-- prettier-ignore-start -->
<!-- banner:start -->
```text
 ░███████  ░███████  ░██████  ░████████ ░████████  ░███████ ░██░████
░██       ░██    ░██      ░██ ░██    ░██░██    ░██░██    ░██░███
 ░███████ ░██        ░███████ ░██    ░██░██    ░██░█████████░██
       ░██░██    ░██░██   ░██ ░██    ░██░██    ░██░██       ░██
 ░███████  ░███████  ░█████░██░██    ░██░██    ░██ ░███████ ░██
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 scanner
🟩 antivirus
🟩 stable

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: stable — follows semantic versioning from 1.0.

# @leyyo/scanner

The base of the Leyyo platform's virus scanners (`@leyyo/scanner-{driver}`, ClamAV first). A
scanner connection is named, set up like every Leyyo data source, opens on its first scan (at
bootstrap when it is eager), closes at shutdown and is injected into services. Every driver gets the same setup, lifecycle, pool, health
check, metrics and errors from here, and one operation: `scan`.

```ts
import { Injectable } from '@leyyo/core';
import { InjectScanner, scanners, type ScannerBase, type ScanResult } from '@leyyo/scanner';
import { SCANNER_CLAMAV_CONFIG, ScannerClamav } from '@leyyo/scanner-clamav';

ScannerClamav.configure(SCANNER_CLAMAV_CONFIG); // `main`, SCANNER_CLAMAV_*

@Injectable()
class AvatarService {
  @InjectScanner()
  accessor scanner!: ScannerBase; // `main`

  async check(file: Buffer): Promise<ScanResult> {
    return this.scanner.scan(file); // or a Readable of bytes
  }
}

// Every attached scanner at once, results merged:
const result = await scanners.scan(file);
// { verdict: 'infected', threats: ['Eicar-Test-Signature'], engines: ['main'] }
```

## Scanning

`scan(source)` takes the bytes (`Uint8Array`, a `Buffer`) or a stream of byte chunks
(`AsyncIterable<Uint8Array>`; a Node.js `Readable` without an encoding is one), read once to its
end. It answers a `ScanResult`:

| Field     | Value                                                                                  |
| --------- | -------------------------------------------------------------------------------------- |
| `verdict` | `clean` or `infected`; `pending` only from `scanObject` (`ScanVerdict`, a literal)     |
| `threats` | the names of the threats the scanner found, once each; empty when clean                |
| `engines` | the names of the connections that scanned the content, in the order they were attached |

It fails closed: a scan that does not end with the scanner's verdict throws, it never answers
`clean` (scanner-t11, scanner-t54). A driver's verdict that is neither `clean` nor `infected` is a
`ScannerSystemError`, and threats under a `clean` verdict make it `infected`. An error of the
caller's stream comes back as it is (it is not the scanner's), and a chunk that is not bytes (a
stream in text mode) is a `DeveloperError` (`leyyo.scanner.invalid-chunk`), as is a source that is
neither (`leyyo.scanner.invalid-source`).

`scanners.scan(source)` asks every attached connection at once and merges their results: `infected`
when any of them found a threat, the threats of all of them once each, every connection in
`engines`. When one of them fails, the whole scan fails with its error. A stream can be read only
once, so with more than one connection it is a `DeveloperError` (`leyyo.scanner.stream-to-many`):
read it into a `Buffer` first, or scan it with one connection (`scanners.get('main').scan(stream)`)
(scanner-t23). With no connection attached it is a `DeveloperError` too
(`leyyo.scanner.none-attached`): nothing scanned is never clean (scanner-t18).

| Member                                                  | What it does                                    |
| ------------------------------------------------------- | ----------------------------------------------- |
| `scan(source)`                                          | scans the content with this connection          |
| `connect()`, `close()`                                  | the lifecycle calls them (`ScannerHost`)        |
| `ping()`                                                | the health check, the driver's cheapest call    |
| `native`, `mapError(e, op?)`                            | the driver's client; its errors as the classes  |
| `scanners.get(name?)`, `scanners.get(Class, name?)`     | the connection of a name, typed by its class    |
| `scanners.find(name?)`, `scanners.list()`               | the connection or `undefined`; every connection |
| `scanners.scan(source)`                                 | every connection at once, merged                |
| `scanObject(object, options?)`                          | the verdict of a stored object (below)          |
| `scanners.scanObject(object, options?)`                 | every connection that scans objects, merged     |
| `verdictOf(event)`                                      | the verdict in an event of the service (below)  |
| `scanners.receive(event)`, `scanners.onVerdict(fn)`     | reads an event, hands its verdict to listeners  |
| `canScan`, `canScanObject`, `canReadEvents`             | what the driver supports                        |
| `@InjectScanner(name?)`, `@InjectScanner(Class, name?)` | injects a connection, read on every access      |

### Stored objects

A scanning service of a cloud scans an object in its own storage when it is written; it takes no
content. `scanObject(object, options?)` reads the verdict a scanner has for such an object:

```ts
const result = await scanners.scanObject(
  { bucket: 'uploads', key: 'avatars/42.png' }, // version?: for a versioned storage
  { waitMs: 5000, pollMs: 500 }, // look again while it is pending, up to 5 s
);
// { verdict: 'clean' | 'infected' | 'pending', threats, engines }
```

- `pending`: the scanner has no verdict yet (still scanning, or it has not seen the object). It is
  never clean; `@IsVirusFree` fails it (scanner-t46). Without `waitMs` it looks once.
- A driver scans content (`scan`), objects (`scanObject`) or both: `canScan`, `canScanObject`. A
  call it does not support is `leyyo.scanner.unsupported`. `scanners.scanObject` asks only the
  connections that scan objects and merges `infected` over `pending` over `clean`
  (`leyyo.scanner.none-for-objects` without one; `scanners.scan` likewise,
  `leyyo.scanner.none-for-content`).
- A wrong object (no bucket or key) is `leyyo.scanner.invalid-object`; a negative or non-finite
  `waitMs` / `pollMs` is `leyyo.scanner.invalid-wait`.
- ClamAV scans content only. The memory scanner does both: `putObject(object, content, { isPending })`
  and `finishObject(object)` play the storage and the service in tests.

### Verdicts as events

The scanning services also push each verdict as an event, with the threat names (GuardDuty to
EventBridge, Defender to Event Grid). Leyyo parses and dispatches them; the transport (an SQS
consumer, an HTTP route) and where the verdicts are kept are the application's.

```ts
const off = scanners.onVerdict(async (v) => {
  // v: { object: { bucket, key, version? }, engine, result?: ScanResult, error?: BaseError }
});
const verdict = await scanners.receive(event); // an object, or its JSON (an SQS body)
```

- `verdictOf(event)` of a connection reads one event: an `ObjectVerdict` with `result` (`clean`, or
  `infected` with the threat names), or with `error`, a `ScannerSystemError` (`op: 'event'`, the
  service's `reason` and `detail`) for a scan that ended without a verdict. It does not throw for
  that, so a queue does not deliver it again and again; it is never clean (scanner-t87). `undefined`
  for any other event.
- An event of the service's verdict type without its object or result is
  `leyyo.scanner.invalid-event`; an array (an Event Grid delivery) is `leyyo.scanner.event-array`:
  pass its events one by one. A driver without events: `leyyo.scanner.unsupported` (`canReadEvents`).
- `scanners.receive(event)` asks the connections that read events, in the order they were
  attached; the first that knows the event gives the verdict. Then it awaits every listener of
  `onVerdict`, one after the other; when one fails, `receive` rejects with its error, so the
  transport retries (write listeners that may run twice). `undefined` when no connection knows the
  event, and then no listener runs. No connection that reads events: `leyyo.scanner.none-for-events`.
- `ScannerMemory` reads events of its own shape (`ScannerMemoryEvent`, `type:
SCANNER_MEMORY_EVENT`), for tests of code that receives verdicts.

The option every driver shares is `timeoutMs`: how long the scanner may stay silent. Each driver
gives it a default (its README says which): a generous ceiling meant only to stop waiting forever on
a scanner that went silent, not to bound the length of a scan; `0` turns it off.

## Setup

```ts
ScannerClamav.configure(SCANNER_CLAMAV_CONFIG); // `main`, attached at the start
ScannerClamav.named('uploads').configure(SCANNER_CLAMAV_CONFIG); // SCANNER_CLAMAV_UPLOADS_*
const spare = ScannerClamav.named('spare').configure({ host: 'clamd-2' }).optional().attach();
```

`.configure(...)` (required, once) takes the options, or the config of the driver (its FQN token,
its class, or an arrow returning it), read at bootstrap. `.native(...)` takes what the driver lets
through (ClamAV: Node's socket options), `.hook(...)` a hook of this connection only,
`.optional()` lets the application start without it, and `.attach()` builds it on its line (it is
built at the start otherwise). Names are kebab-case and unique in the pool.

A config reference the driver cannot read is a developer error with core's keys, the same in every
area: `leyyo.core.config.no-config` when the setup is built (`.attach()`, or the start for a setup
that is not attached) and the driver has no config, so it takes options only, or its config is not a
`@Config` class (for a name other than `main`); `leyyo.core.config.wrong-config` when the options
are read at start and the reference names another driver's config. Both carry `area` (`scanner`) and
`name` (the connection) in their params; `wrong-config` adds `expected` and `actual`, the two config
classes.

## When a connection opens

A scanner driver only sends scans (`static direction` of `ScannerBase`: `outbound`, the
`ConnectionDirection` of `@leyyo/core`), so its connection opens on its first `scan`,
`scanObject` or `ping`, not at bootstrap (`connections.start` of `@leyyo/core`, the leyyo `dsr.3.8`
rule). Its driver loads its library there (`await import(...)`): importing a driver loads nothing,
and the cloud drivers re-export their SDK only from their `/sdk` entry.

- The host still reads and checks the config of every connection at bootstrap: a missing or wrong
  key stops the start, opened or not.
- A connection may be attached later than that: inside a bootstrap or a ready hook of the
  application (a driver chosen by the config, loaded with `await import(...)`), or while the
  application runs. `ScannerHost` takes it in as it is attached, nothing to declare: its first scan
  opens it, it has its health check and closes at shutdown. During the start its config is checked
  and an eager one opened before the application runs, so a wrong key or an unreachable server still
  stops the start (the `ready` or `verify` hook `ScannerHost.connectLate`); while the application
  runs such a failure is logged as an error and the scan fails (scanner-t126 … scanner-t128).
  `@OnBootstrap({ before: [ScannerHost] })` is not needed for it (it works too). The module of
  `@leyyo/scanner` (or a driver) must be imported before `lifecycle.start()`, as for every class
  with hooks: a host first loaded by an `import()` inside a hook never joins the start.
- Concurrent first scans share one open. One whose open fails fails with the mapped error
  (`op: 'connect'`), never with `clean`, and the next scan tries again (scanner-t110); an optional
  connection is marked down and tried again in the background.
- The health check of an optional connection that never opened answers `UP` with
  `{ connection: 'idle' }` and asks nothing; a required one (the default) is opened by its check,
  so a scanner that is down reads `DOWN` before the first scan. Once open it asks the scanner
  (scanner-t112).
- At shutdown only the connections that opened are closed; after it no scan opens one again.
- `native` before the first scan is a `DeveloperError` (`leyyo.scanner.not-open`); `await
connection.connect()` opens it by hand. `verdictOf` reads an event and opens nothing.
- The start logs `connection left for its first use` once per connection, and the first open
  `connection opened on its first use` (scanner-t122).

`eager: true` in `.configure(...)`, the connection's `SCANNER_<DRIVER>_EAGER`
(`SCANNER_CLAMAV_EAGER`, `SCANNER_CLAMAV_UPLOADS_EAGER`) or `SCANNER_EAGER` for every scanner
connection (it wins over the other two) opens it at bootstrap again. The memory scanner of
`/testing` is eager by default; `eager: false` leaves it for its first scan.

**A behaviour change** (sql-22, 2026-12-02): a scanner that is down or a wrong secret no longer
stops the start; the first scan fails instead (closed: never `clean`; scanner-t110). `eager: true`
(or `SCANNER_EAGER=true`) brings back the failed start.

## Optional connections

A connection is required unless it says `.optional()`: one that cannot open stops the start when
it is eager, and fails its scans when it opens on its first scan. An
optional one that cannot open is logged once as down and tried again in the background; its scans
fail at once with `ScannerUnavailableError` until it is back. Only `ScannerUnavailableError`
marks a connection down; the other classes fail that scan only.

## The validator

`IsVirusFree` (`leyyo.scanner.IsVirusFree`) checks a field that holds the `ScanResult` of the
content: `clean` passes, `infected` fails with `Contains a virus` (`IsVirusFree#infected`), `pending`
fails with `Is still being scanned for viruses` (`IsVirusFree#pending`), and a
missing value or anything that is not a scan result (no engine, an unknown verdict) fails with
`Must be scanned for viruses` (`IsVirusFree#not-scanned`). It also runs on an empty field
(`runOnEmpty`), so a field that was never scanned never passes (scanner-t26).

```ts
class UploadDto {
  @Field('unknown')
  @IsVirusFree()
  scan!: ScanResult;
}
```

## Errors

| Class                     | Status | When                                                                                     |
| ------------------------- | ------ | ---------------------------------------------------------------------------------------- |
| `ScannerUnavailableError` | 503    | the scanner cannot be reached (refused, reset before the scan, unknown host); marks down |
| `ScannerTimeoutError`     | 504    | the scanner stayed silent longer than `timeoutMs`                                        |
| `ScannerQuotaError`       | 429    | the scanner refused the scan for now: a limit, a rate, a quota                           |
| `ScanTooLargeError`       | 413    | the content is larger than the scanner takes; it was not scanned                         |
| `ScannerSystemError`      | 500    | any other failure: an answer it could not read, an error it reported, a dropped scan     |

Every one carries the connection's name (`connection`, `main` by default), the driver's technology
(`driver`: `clamav`, `aws`, `azure`) and the operation (`op`: `connect`, `ping`, `scan`) in its
params, never the content; the library's error is the cause (scanner-t10, scanner-t36). Their texts are in
`src/assets/i18n/en.json`.

## Hooks

`scanners.hook(...)` attaches a hook of every scanner connection: a `ScannerHook` (`opened`,
`closed`, `SourceHook` of `@leyyo/core`) or a `HookTransport` whose `send` gets `scanner.opened` and
`scanner.closed` (`docs/hooks.md` of leyyo/common-mono). `.hook(...)` of a setup attaches one for
that connection only; a connection with hooks of its own skips the defaults unless one was attached
with `{ override: true }`. A failing hook never fails `connect` or `close` (test-t32, run by
`contract.test.ts`).

## Health and metrics

`ScannerHost` gives every connection a non-critical health check, `scanner-<name>` (`ping()`), in
`healthChecks` of `@leyyo/core`, and `scannerMetrics` measures every scan through `metricFactory` of
`@leyyo/core`. They reach the infra endpoints when the application has imported `@leyyo/app-infra`,
which plugs itself into the core (`@leyyo/scanner` never depends on it, scanner-t123):

| Metric                          | Type      | Labels                                                             |
| ------------------------------- | --------- | ------------------------------------------------------------------ |
| `scanner_scans_total`           | counter   | `connection`, `result` (`clean`, `infected`, `pending` or `error`) |
| `scanner_scan_duration_seconds` | histogram | `connection`                                                       |

Labels never hold a threat name, a file name or the content (scanner-t16).

## Tests

`@leyyo/scanner/testing` has a memory scanner and the shared driver tests (the suite needs
Vitest, an optional peer):

```ts
import { EICAR, ScannerMemory } from '@leyyo/scanner/testing';
import { scannerSuite } from '@leyyo/scanner-testing'; // loads Vitest

ScannerMemory.create().configure({}).attach();
await scanners.scan(Buffer.from(EICAR)); // infected: Eicar-Test-Signature

scannerSuite({ attach: (name) => MyDriver.create(name).configure({ ... }).attach() });
```

`ScannerMemory` knows one virus, the EICAR anti-virus test string (`EICAR`, from eicar.org,
harmless): content that holds it anywhere, also split between the chunks of a stream, is
`infected` with `Eicar-Test-Signature` (`EICAR_THREAT`, as clamd names it); anything else is
`clean`. It has no config and reads no environment variable. `scannerSuite` checks a driver
against its scanner: the ping, clean bytes, empty content, the EICAR string as bytes and split
over a stream, a clean stream of several chunks.

## Writing a driver

A driver extends `ScannerBase<N, O, C>` (`N` its client, `O` its options, `C` its config
interface, `O` by default) and `ScannerSetup`, and implements `open` (make the client and check
that the scanner answers), `shut`, `check` (the ping), `errorClassOf(e)` (its library's errors as
the classes above; `isNetworkCode(code)` tells Node's codes of a server that cannot be reached), and
one or both of
`inspect(native, source)` (scan content, give a `ScanFinding`; throw when there is no verdict) and
`inspectObject(native, object)` (the verdict of a stored object; `pending` while it has none), and,
for a service that pushes its verdicts, `readEvent(event)` (an `EventFinding`: the object with the
finding, with `failure`, or `invalid` with the missing field; `undefined` for other events). Its
tests run `scannerSuite({ attach, content?, objects? })`: `content: false` for a driver of objects
only, `objects: { bucket, put, waitMs }` to store the suite's objects where the service watches
them.
