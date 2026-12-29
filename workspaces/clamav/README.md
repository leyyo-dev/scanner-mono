<!-- prettier-ignore-start -->
<!-- banner:start -->
```text
 ░███████  ░███████  ░██████  ░████████ ░████████  ░███████ ░██░████
░██       ░██    ░██      ░██ ░██    ░██░██    ░██░██    ░██░███
 ░███████ ░██        ░███████ ░██    ░██░██    ░██░█████████░██
       ░██░██    ░██░██   ░██ ░██    ░██░██    ░██░██       ░██
 ░███████  ░███████  ░█████░██░██    ░██░██    ░██ ░███████ ░██

          ░██
          ░██
 ░███████ ░██ ░██████  ░█████████████  ░██████ ░██    ░██
░██    ░██░██      ░██ ░██   ░██   ░██      ░██░██    ░██
░██       ░██ ░███████ ░██   ░██   ░██ ░███████ ░██  ░██
░██    ░██░██░██   ░██ ░██   ░██   ░██░██   ░██  ░██░██
 ░███████ ░██ ░█████░██░██   ░██   ░██ ░█████░██  ░███
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 scanner
🟩 clamav
🟩 antivirus
🟩 experimental

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: experimental, no stability promise yet.

# @leyyo/scanner-clamav

The ClamAV driver of the Leyyo scanners (`@leyyo/scanner`): scans content with ClamAV's daemon,
clamd, over its TCP protocol. It uses Node.js only (`node:net`); no library is installed.

```ts
import { SCANNER_CLAMAV_CONFIG, ScannerClamav } from '@leyyo/scanner-clamav';

ScannerClamav.configure(SCANNER_CLAMAV_CONFIG); // `main`: SCANNER_CLAMAV_*
ScannerClamav.named('uploads').configure({ host: 'clamd.internal', port: 3310 });
ScannerClamav.named('spare')
  .configure(SCANNER_CLAMAV_CONFIG) // SCANNER_CLAMAV_SPARE_*
  .native({ family: 4, keepAlive: true }) // Node's socket options
  .optional();
```

`.configure(...)` takes `host` (required), `port` (`3310` when missing), `insecure` (the exception
from the transport policy, `{ reason }`; see below), `connectTimeoutMs`, `timeoutMs` and `chunkBytes`. `.native(...)` takes Node's socket options (`family`, `localAddress`, `localPort`,
`lookup`, `noDelay`, `keepAlive`, `keepAliveInitialDelay`, `autoSelectFamily`); the host and the
port are the options'.

| Key                                 | Field              | Default | Changes while running              |
| ----------------------------------- | ------------------ | ------- | ---------------------------------- |
| `SCANNER_CLAMAV_HOST`               | `host`             | none    | never (sealed)                     |
| `SCANNER_CLAMAV_PORT`               | `port`             | `3310`  | never (sealed)                     |
| `SCANNER_CLAMAV_INSECURE_REASON`    | `insecure.reason`  | none    | never (sealed)                     |
| `SCANNER_CLAMAV_CONNECT_TIMEOUT_MS` | `connectTimeoutMs` | 10000   | a tuning field; applies on restart |
| `SCANNER_CLAMAV_TIMEOUT_MS`         | `timeoutMs`        | 120000  | a tuning field; applies on restart |
| `SCANNER_CLAMAV_CHUNK_BYTES`        | `chunkBytes`       | 65536   | a tuning field; applies on restart |

A connection named `uploads` reads `SCANNER_CLAMAV_UPLOADS_*`. clamd has no authentication: keep
its port inside the cluster, never published.

## Plain TCP: the transport policy

**Behaviour change (2026-12-03, common-1660):** clamd speaks plain TCP, so the content of every
scan travels unencrypted. The connection is reported to the transport policy of `@leyyo/core`
(`transportPolicy`, kind `clamav`, `host:port`, `none`) when it opens, and a clamd off loopback
fails the open with `leyyo.core.transport.refused`, in every environment. A clamd on loopback
(`localhost`, `127.0.0.1`, `::1`: a sidecar in the same pod, a container on the machine) needs
nothing. Run clamd as a sidecar where you can; when it runs elsewhere on a protected network, give
the exception with its reason, `.configure({ host, insecure: { reason: 'clamd behind the mesh' } })`
or `SCANNER_CLAMAV_INSECURE_REASON`, or trust the network once for the deployment
(`TRANSPORT_TRUSTED_HOSTS` with `TRANSPORT_TRUSTED_REASON`, e.g. `*.svc.cluster.local` behind a
service mesh doing mTLS). The reason is required in `staging` and `production`; every exception is
warned about once and listed in the health output (`transport-exceptions`, a health check of
`@leyyo/core`'s transport policy, not one of this package).

## How it scans

- **One TCP connection per scan.** `scan` connects, sends `zINSTREAM`, then the content in chunks of
  a 4-byte big-endian length and at most `chunkBytes` bytes (never a chunk of length 0, which would
  end the content; scanner-t31), then a chunk of length 0, and reads clamd's answer. A stream is
  sent while it is read, so a large upload is never held in memory (scanner-t124). Many scans run at
  once; clamd queues them (`MaxThreads`, `MaxQueue`).
- **The verdict:** `stream: OK` is `clean`; `stream: <name> FOUND` is `infected` with that threat
  (`Eicar-Test-Signature` for the EICAR test string).
- **Opening and the health check** send `zPING` and want `PONG`. The connection opens on its first
  scan, so a clamd that cannot be reached fails that scan; with `eager: true`
  (`SCANNER_CLAMAV_EAGER`) it stops the start (or, `.optional()`, is tried again in the
  background).
- `native` is the `ClamdClient` of the connection (`ping()`, `scan(source)`, `address`).

## Errors

| What happened                                                            | Error                     |
| ------------------------------------------------------------------------ | ------------------------- |
| refused, unknown host, unreachable, no connect within `connectTimeoutMs` | `ScannerUnavailableError` |
| connected, then silent longer than `timeoutMs`                           | `ScannerTimeoutError`     |
| `INSTREAM size limit exceeded` (past clamd's `StreamMaxLength`)          | `ScanTooLargeError`       |
| another answer, or the connection dropped or closed before an answer     | `ScannerSystemError`      |
| the caller's stream failed                                               | its own error, as it is   |

None of them answers `clean`. A connection that drops while the content is sent is a
`ScannerSystemError`, not `ScannerUnavailableError`: clamd closes the connection when the content
passes its limit, so such a drop does not mark the connection down; a clamd that is really gone
refuses the next scan. The content never goes into a log or an error; `ScannerSystemError` carries
clamd's answer (`answer`), which never holds content (scanner-t36, scanner-t125).

**Behaviour change (2026-12-25):** `connectTimeoutMs` limits the TCP connect alone (10 s by default);
before, an address nothing answers on held every scan for the whole `timeoutMs`.

`timeoutMs` is how long clamd may stay silent (Node's socket timeout): while it
reads the content and between the last byte and its answer. Its default, 120 seconds, is clamd's
own `ReadTimeout`; `0` turns it off. A slow stream of the caller counts as silence too.

## Size limits

clamd refuses content past `StreamMaxLength` (25 MB by default, up to 4 GB); its `MaxFileSize` and
`MaxScanSize` limit what it scans inside. Raise them in `clamd.conf` (in the official image:
`CLAMD_CONF_StreamMaxLength=1G` and the like) for large uploads, and keep `chunkBytes` below
`StreamMaxLength`.

## Tests

The unit tests run against a fake clamd on a port of localhost (`net.createServer`): clean, found,
the chunk framing, the size limit, a refused port, an unknown host, a silent clamd. The shared
suite (`scannerSuite` of `@leyyo/scanner-testing`) runs against a real clamd when `SCANNER_CLAMAV_HOST` is set
(`ly-clamav` of the leyyo catalog: `SCANNER_CLAMAV_HOST=localhost`, `SCANNER_CLAMAV_PORT=33310`)
and is skipped otherwise. clamd answers `PONG` only once its signatures are loaded, which takes a
minute after a start.
