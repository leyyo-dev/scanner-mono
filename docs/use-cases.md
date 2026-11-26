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
