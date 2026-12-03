<!-- prettier-ignore-start -->
<!-- banner:start -->
```text
 ░███████  ░███████  ░██████  ░████████ ░████████  ░███████ ░██░████
░██       ░██    ░██      ░██ ░██    ░██░██    ░██░██    ░██░███
 ░███████ ░██        ░███████ ░██    ░██░██    ░██░█████████░██
       ░██░██    ░██░██   ░██ ░██    ░██░██    ░██░██       ░██
 ░███████  ░███████  ░█████░██░██    ░██░██    ░██ ░███████ ░██

░█████████████  ░███████ ░████████  ░███████
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██ ░███████ ░██    ░██ ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 monorepo

🟦 typescript

🟥 x-monorepo

# @leyyo/scanner-mono

Virus scanning of the Leyyo platform for Node.js: the scanner base and its drivers. A scanner
connection is named, set up the same way for every scanner, opens on its first scan (at bootstrap
when it is eager) and closes at shutdown, and is injected into services. Content is scanned as bytes
or as a stream through one API, `scanners.scan(...)` asks every attached scanner and merges their
verdicts, and the `IsVirusFree` validator refuses content that is infected or was never scanned
(scanner-t25, scanner-t26). Every failure throws; nothing is ever taken as clean without a scanner's
verdict. Each workspace versions on its own. The design is in `docs/design.md`.

| Workspace | Folder               | Package                  | What it is                                                         |
| --------- | -------------------- | ------------------------ | ------------------------------------------------------------------ |
| base      | `workspaces/base`    | `@leyyo/scanner`         | the scanner base, the validator and the memory scanner             |
| testing   | `workspaces/testing` | `@leyyo/scanner-testing` | the shared driver tests, on Vitest; a dev dependency of tests only |
| clamav    | `workspaces/clamav`  | `@leyyo/scanner-clamav`  | ClamAV's clamd over its TCP protocol (`INSTREAM`), Node.js only    |
| aws       | `workspaces/aws`     | `@leyyo/scanner-aws`     | GuardDuty Malware Protection for S3: the verdict tag of an object  |
| azure     | `workspaces/azure`   | `@leyyo/scanner-azure`   | Defender for Storage malware scanning: the verdict tag of a blob   |

## Commands

| Command                    | What it does                                                           |
| -------------------------- | ---------------------------------------------------------------------- |
| `npm run check`            | typecheck, lint, format check, knip and the tests                      |
| `npm run build`            | builds every workspace into its `dist/`                                |
| `npm test`                 | runs the tests; the clamd suite runs only when its variable is set     |
| `npm run test:dist`        | runs the tests against the built `dist/` output                        |
| `npm run fix`              | formats and fixes lint problems                                        |
| `leyyo commit "<message>"` | commits everything, raising the version of every workspace when needed |
| `leyyo publish`            | pushes, tests, builds and publishes every workspace the registry lacks |
