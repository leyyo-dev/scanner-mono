# Contributing

Leyyo monorepo of virus scanners (the leyyo `mon` rules). The base package `@leyyo/scanner` lives
in `workspaces/base`; every driver is `@leyyo/scanner-{role}` in `workspaces/{role}`. The root
`workspaces` field lists them in build order. The design and its decisions are in
`docs/design.md`, the reasons behind the features in `docs/use-cases.md`, the later work in
`docs/todo.md` of leyyo/common-mono; `workspaces.md` lists the drivers. The developer tools
(version, commit, publish, banner, generate) come from the global leyyo CLI
(`npm i -g @leyyo/cli-runner`); nothing a CI runs needs it.

## Dependencies

- `@leyyo/core` comes from the registry (leyyo/common-mono publishes it). It is a peer dependency
  of every package, and a dev dependency for its own tests. `vitest` (the shared suite) is an
  optional peer of the base. Health and metrics go through the contracts of `@leyyo/core`; the
  packages never depend on `@leyyo/app-infra`.
- `@leyyo/scanner` is a peer dependency of every driver (a `^` range of its version), linked with
  `"*"` as a dev dependency.
- A driver installs its library alone and re-exports it only from its `/sdk` entry (`s3` of
  `@leyyo/scanner-aws/sdk`, `azure` and `azureIdentity` of `@leyyo/scanner-azure/sdk`), never from
  its main entry: it loads it when its connection opens (`await import(...)`, `s3-sdk.ts`,
  `blob-sdk.ts`) and its sources import only its types; the cloud drivers take their credentials from
  `@leyyo/cloud-aws` / `@leyyo/cloud-azure`, peer dependencies as in leyyo/bucket-mono. The ClamAV driver uses only Node.js
  (`node:net`): clamd's protocol is small and stable, so it installs nothing.
- Scanners are data sources (the leyyo `dsr` rule): a driver `Scanner{Driver}` extends
  `ScannerBase`, its setup `ScannerSetup` (`.configure(...)`, `.native(...)`, `.hook(...)`,
  `.optional()`, `.attach()`); its config `Scanner{Driver}Config` (`SCANNER_{DRIVER}_*`) is on
  demand, with the host, the port and the credentials `@Sealed()` and the timeouts and sizes open
  (`dsr.9.1`). A driver reads its options when it opens, never in its constructor.
- A connection opens on its first scan (`static direction` `outbound`, `connections.start`,
  `dsr.3.8`) unless it is eager (`eager: true`, `SCANNER_<DRIVER>_EAGER`, `SCANNER_EAGER`); `scan`,
  `scanObject` and `ping` open it (`ensureNative`). The memory scanner is eager by default. A test
  that needs the connection open at start configures `eager: true`.
- No package reads environment variables itself.
- There is no `scanner-contracts` and no `scanner-types`.
- Inside this repository packages resolve to their source through the `@leyyo/scanner-mono`
  condition (tsconfig `customConditions`, Vitest `resolve.conditions`), in builds to `dist/`.

## Code

English, JSDoc on every export, `.ts` extensions in relative imports, `import type`, full
strictness, no `any`, standard TC39 decorators, `@leyyo/core` imported first. FQNs come from each
package's `src/leyyo/namespace.ts` (`leyyo.scanner`, `leyyo.scanner.clamav`), never typed by hand:
`@ErrorDef(FQN, { ... })` adds the class name, `FQN.of('X')` names anything else.

- Fail closed: no code path answers `clean` without a scanner's verdict. A driver's `inspect`
  throws when it has no verdict; the base checks the verdict it gives.
- A driver maps the errors of its library to the classes of `@leyyo/scanner` in `errorClassOf`
  (`isNetworkCode(code)` for Node's codes of an unreachable server) and throws the classes itself
  for what it finds in the answers (`ScanTooLargeError`, `ScannerSystemError`). Only
  `ScannerUnavailableError` marks a connection down (`dsr.10`).
- The content never goes into a log, an error, a metric label or a hook; neither do threat names
  into labels.
- `ScannerHost` registers a non-critical health check per connection (`scanner-<name>`) with
  `healthChecks` of `@leyyo/core`; `scannerMetrics` creates `scanner_scans_total{connection, result}`
  and `scanner_scan_duration_seconds{connection}` through `metricFactory` at their first use,
  measured in the base for every driver.
- Every package registers itself with `packageGuard` in `src/leyyo/guard.ts`, the first import of its
  `index.ts`. Error, validator and literal texts live in `workspaces/base/src/assets/i18n/en.json`
  (the leyyo `txt` rule); a test checks them.

## Tests

- Vitest; tests live in each package's `test/` folder as `*.test.ts`, named by their id
  (`[scanner-t12] ...`, numbers from `commands/next-id.cjs` of leyyo/common-mono).
- `describe`/`test` are imported from `vitest` (never `it`); assertions use `node:assert`
  (`import { strict as assert } from 'node:assert'`), and `testMatch` of `@leyyo/core/testing`
  where it has no form. Never Vitest's `expect`.
- Test runs are quiet: test workers write nothing to stdout (`vitest.setup.ts`).
- The contract of every data source area (pool, setup, host, attach guard, optional connections,
  closed and dropped connections, health checks, hooks, metrics) runs from `dataSourceContractSuite` of `@leyyo/test/vitest` in
  `workspaces/base/test/contract.test.ts`, through a fake driver; the guard tests of every
  package are `guardSuite(...)`.
- The memory scanner of `@leyyo/scanner/testing` (`ScannerMemory`, `prv.6.8`) runs the shared
  suite (`scannerSuite` of `@leyyo/scanner-testing`) always. A driver runs it against its scanner when its own keys are set
  (`dsr.7.1`) and is skipped otherwise; each also has tests without a server. ClamAV's unit tests
  run against a fake clamd made with `net.createServer` in the test; the AWS and Azure unit tests
  against a fake `send` / `getTags` of their SDK.
  | Keys                                                                                                                             | Local container                   |
  | -------------------------------------------------------------------------------------------------------------------------------- | --------------------------------- |
  | `SCANNER_CLAMAV_HOST`, `SCANNER_CLAMAV_PORT`                                                                                     | `ly-clamav` (ClamAV 1.5, `33310`) |
  | `SCANNER_AWS_BUCKET`, `SCANNER_AWS_ENDPOINT`, `SCANNER_AWS_REGION`, `SCANNER_AWS_ACCESS_KEY_ID`, `SCANNER_AWS_SECRET_ACCESS_KEY` | `ly-minio` (`39000`)              |
  | `SCANNER_AZURE_CONNECTION_STRING`, `SCANNER_AZURE_CONTAINER`                                                                     | `ly-azurite` (`40000`)            |
- A suite gated on a server's keys names what it runs against with `vitestKit.useRealRun(...)` of
  `@leyyo/test`. A full run with the server keys and `LEYYO_REAL_RUNS=1`
  (`LEYYO_REAL_RUNS=1 npm test`) records it in `docs/real-runs.json`; never record with a filter
  (`-t`, one file), and never write a line by hand.
- The cloud drivers have no scanning service locally: their server tests write the object and then
  the tag GuardDuty or Defender would write (MinIO keeps object tags, Azurite blob index tags).
- The EICAR test string is built from two parts in the sources, so a scanner on the developer's
  machine never reports a source file.

## Before committing

`npm run check` must pass. Packages version on their own: every commit raises the version of each
package it changes and leaves the others as they are. Stage the files (`git add`), then
`leyyo commit "<message>"` raises the build number of the changed packages when needed
(`leyyo bump minor -w <workspace>` and the like for a bigger step). The pre-commit hook
(`leyyo guard`) refuses a commit that leaves a changed package at its version in `HEAD` or moves
the version of a package that did not change.
