# Use cases

The reasons behind the features of leyyo/scanner-mono, written down so the examples, the tutorials
and the getting-started guide (Phase 6 of `todo.md` in leyyo/common-mono) can tell the story behind
each API. One section per feature: the situation a team meets, what a NestJS team does about it
today, what Leyyo offers, and what it brings. The design is in `design.md`.

## Uploads scanned before anyone opens them (2026-11-26)

**Situation.** Users upload documents and images. Before the files are stored or shown to other
users they must be checked for viruses, also files of several hundred megabytes, and a scanner
that is down or slow must never let a file through.

**In NestJS.** There is no scanning module. Teams call clamd with a community client (`clamscan`,
`clamdjs`) in a provider of their own, map its errors by hand and often treat a timeout or a
refused connection as "no virus found".

**What Leyyo offers.** `@leyyo/scanner` with `@leyyo/scanner-clamav`: a named connection set up like
every data source, `scan` of bytes or a stream, and the validator `IsVirusFree`.

```ts
ScannerClamav.configure(SCANNER_CLAMAV_CONFIG); // SCANNER_CLAMAV_HOST, SCANNER_CLAMAV_PORT

const result = await scanners.scan(upload); // a Buffer; a stream with one scanner
if (result.verdict === 'infected') {
  throw new UnprocessableContentError({ threats: result.threats.join(', ') });
}
```

**What it brings.**

- Fail closed: every failure (unreachable, timeout, too large, an answer it cannot read) throws;
  nothing answers `clean` without a scanner's verdict. Tests: scanner-t11, scanner-t32,
  scanner-t33, scanner-t35, scanner-t36, scanner-t38.
- A stream is scanned while it is read, in chunks, never held in memory. Tests: scanner-t31,
  scanner-t5, scanner-t37.
- Health, metrics, optional connections and hooks come from the base, as for every data source.
- `ScannerMemory` of `@leyyo/scanner/testing` knows the EICAR test string, so code that scans is
  tested without clamd. Tests: scanner-t15.

## A DTO that says its file is clean (2026-11-26)

**Situation.** An endpoint takes an upload whose scan ran earlier (a pipe, a middleware, another
service); the handler must not run when the file is infected or was never scanned.

**What Leyyo offers.** `@IsVirusFree()` on the field that holds the `ScanResult`: `clean` passes,
`infected` fails with "Contains a virus", a missing or foreign value fails with "Must be scanned for
viruses", in the language of the call. Tests: scanner-t24, scanner-t25, scanner-t26.

## Two engines, one answer (2026-11-26)

**Situation.** A regulated customer wants every file checked by two scanners, and a file counts as
infected when either finds something.

**What Leyyo offers.** `scanners.scan(bytes)` asks every attached connection at once and merges:
`infected` when any found a threat, the threats united, every engine named in `engines`; one
failing fails the scan. Tests: scanner-t19, scanner-t20, scanner-t21, scanner-t23.

## Scanning in the cloud's own storage (2026-11-26)

**Situation.** Uploads go straight to S3 or Azure Blob Storage (a signed link, a pipeline of
another team), and the account already pays for the cloud's scanner: GuardDuty Malware Protection
for S3 or Microsoft Defender for Storage. The service must not hand a file on before the scanner
said it is clean, and must not download it again just to scan it.

**In NestJS.** Nothing ready: teams call `GetObjectTagging` or `getTags` by hand, compare the tag
with a string copied from the docs, and an object that has no tag yet, a skipped scan
(`UNSUPPORTED`, `Not scanned`) or a typo in the value easily ends up treated as clean.

**What Leyyo offers.** `@leyyo/scanner-aws` and `@leyyo/scanner-azure`, connections like every
scanner whose `scanObject` reads the verdict the service wrote on the object: clean, infected, or
`pending` while there is none yet, with `waitMs` to wait for it.

```ts
ScannerAws.configure(SCANNER_AWS_CONFIG); // SCANNER_AWS_BUCKET, SCANNER_AWS_REGION

const result = await scanners.scanObject({ bucket: 'uploads', key }, { waitMs: 5_000 });
if (result.verdict !== 'clean') {
  // infected, or still pending: never hand it on
}
```

**What it brings.**

- Fail closed: no tag is `pending`, never clean; a skipped or failed scan and a missing object are
  `ScannerSystemError`. Tests: scanner-t60, scanner-t61, scanner-t73, scanner-t74.
- Throttling of S3 and of the storage account is `ScannerQuotaError` (429), never a connection
  that is down. Tests: scanner-t62, scanner-t75.
- The same shared suite as every driver, against MinIO and Azurite with the tag set by the test.
- The verdict as an event, with the threat names: see the next section.

**scanner-u84** scanner-t59, scanner-t60, scanner-t61, scanner-t68, scanner-t72, scanner-t73, scanner-t74, scanner-t81

## Verdicts pushed by the cloud (2026-11-26)

**Situation.** Polling the tag of every upload costs a request per look and waits longer than it
must; the cloud already pushes each verdict, with the names of the threats, to EventBridge or Event
Grid. The team wants to act on it (quarantine, notify, mark the record) as it arrives, from the
queue or the webhook it already runs.

**In NestJS.** Each team writes a parser for the event, guesses which statuses are failures, and
often answers a skipped scan with an exception, so the queue redelivers it forever.

**What Leyyo offers.** `scanners.receive(event)` reads one event (an object or the JSON of an SQS
body) with the connection whose service sent it, and hands the verdict to the listeners of
`scanners.onVerdict`; the transport stays the application's.

```ts
scanners.onVerdict(async (v) => {
  if (v.result?.verdict === 'clean') await uploads.release(v.object.key);
  else await uploads.quarantine(v.object.key, v.result?.threats ?? [], v.error);
});

// An SQS consumer of the EventBridge rule; a failing listener rejects, so SQS delivers again.
for (const message of messages) await scanners.receive(message.Body);
```

**What it brings.**

- A scan without a verdict is a verdict with `error`, never clean and never an endless retry.
  Tests: scanner-t87, scanner-t95, scanner-t100.
- Events that are not verdicts are `undefined`; a malformed verdict event or a whole Event Grid
  array is a developer error. Tests: scanner-t88, scanner-t96, scanner-t101.
- Event Grid's webhook handshake in one call: `ScannerAzure.validationOf(body)`. Tests: scanner-t103.

**scanner-u105** scanner-t86, scanner-t89, scanner-t90, scanner-t91, scanner-t93, scanner-t94, scanner-t95, scanner-t98, scanner-t99, scanner-t100
