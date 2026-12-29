<!-- prettier-ignore-start -->
<!-- banner:start -->
```text
 ░███████  ░███████  ░██████  ░████████ ░████████  ░███████ ░██░████
░██       ░██    ░██      ░██ ░██    ░██░██    ░██░██    ░██░███
 ░███████ ░██        ░███████ ░██    ░██░██    ░██░█████████░██
       ░██░██    ░██░██   ░██ ░██    ░██░██    ░██░██       ░██
 ░███████  ░███████  ░█████░██░██    ░██░██    ░██ ░███████ ░██

 ░██████  ░█████████░██    ░██░██░████░███████
      ░██      ░███ ░██    ░██░███   ░██    ░██
 ░███████    ░███   ░██    ░██░██    ░█████████
░██   ░██  ░███     ░██   ░███░██    ░██
 ░█████░██░█████████ ░█████░██░██     ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 scanner
🟩 azure
🟩 defender
🟩 blob
🟩 antivirus
🟩 experimental

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: experimental, no stability promise yet.

# @leyyo/scanner-azure

The Azure driver of the Leyyo scanners (`@leyyo/scanner`): the verdict of
[Microsoft Defender for Storage malware scanning](https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning)
on a stored blob, read from the blob index tag Defender writes after its scan. It scans no content
(`canScan` is `false`); `scanObject` reads the verdict. It uses `@azure/storage-blob` (re-exported
as `azure`, `@azure/identity` as `azureIdentity`, both from the `/sdk` entry:
`import { azure } from '@leyyo/scanner-azure/sdk'`) and the Entra ID credentials of
`@leyyo/cloud-azure`. The storage library loads when the connection opens, so importing the driver
loads nothing.

```ts
import { scanners } from '@leyyo/scanner';
import { SCANNER_AZURE_CONFIG, ScannerAzure } from '@leyyo/scanner-azure';

ScannerAzure.configure(SCANNER_AZURE_CONFIG); // `main`: SCANNER_AZURE_*
ScannerAzure.named('archive').configure({
  container: 'archive',
  url: 'https://acme.blob.core.windows.net', // DefaultAzureCredential, or the Entra ID options
});

// After the upload: wait up to 10 s for Defender's verdict; the object's bucket is the container.
const result = await scanners.scanObject({ bucket: 'uploads', key }, { waitMs: 10_000 });
// result.verdict: 'clean' | 'infected' | 'pending'
```

Keep "store scan results as index tags" on in the Defender settings of the account; without it no
tag is written and every blob stays `pending`. The identity of the connection needs
`Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/read` (in
`Storage Blob Data Owner`, or a custom role) and may read the container for the health check.

## Options

`.configure(...)` takes `container` (required), exactly one way to the account (`connectionString` alone; or
`url` with a SAS, with `credential` of the code, or with the Entra ID fields of
`@leyyo/cloud-azure`: `tenantId`, `clientId`, `clientSecret`, `clientCertificatePath`,
`clientCertificatePassword`, `federatedTokenFile`, `managedIdentityClientId`, `authorityHost`;
`DefaultAzureCredential` without any), `insecure` (the exception from the transport policy,
`{ reason }`; see below) and `timeoutMs`. More than one way (a connection string
with a `url`, a SAS with a credential, ...), or none, is a `DeveloperError` at open
(`leyyo.scanner.azure.repeated-credential`, `.missing-account`).
`.native(...)` takes the pipeline options of the client (retries, proxy, user agent).

| Key                                          | Field               | Default                  | Changes while running              |
| -------------------------------------------- | ------------------- | ------------------------ | ---------------------------------- |
| `SCANNER_AZURE_CONTAINER`                    | `container`         | none                     | never (sealed)                     |
| `SCANNER_AZURE_CONNECTION_STRING`            | `connectionString`  | none                     | never (sealed, secret)             |
| `SCANNER_AZURE_URL`                          | `url`               | none                     | never (sealed, secret)             |
| `SCANNER_AZURE_TENANT_ID`, `_CLIENT_ID`, ... | the Entra ID fields | `DefaultAzureCredential` | never (sealed; secrets secret)     |
| `SCANNER_AZURE_INSECURE_REASON`              | `insecure.reason`   | none                     | never (sealed)                     |
| `SCANNER_AZURE_TIMEOUT_MS`                   | `timeoutMs`         | 30000 (`0`: none)        | a tuning field; applies on restart |

A connection named `archive` reads `SCANNER_AZURE_ARCHIVE_*`. The Azure library reads no variable of
its own, so there are no aliases. `container` is the container the health check asks for; every
`scanObject` call names its own container in the object's `bucket`.

The account's blob endpoint (of `url`, or of the connection string: its `BlobEndpoint`, else its
`DefaultEndpointsProtocol` and account) is reported to the transport policy of `@leyyo/core`
(`transportPolicy`, kind `azure`, common-1660) when the connection opens, without its SAS. An
`https://` endpoint goes anywhere; Azurite (`UseDevelopmentStorage=true`, `127.0.0.1`) is loopback.
**Behaviour change (2026-12-03):** an `http://` endpoint off loopback
(`DefaultEndpointsProtocol=http`) now fails the open with `leyyo.core.transport.refused`, in every
environment, unless the connection has an exception with its reason, `insecure: { reason }` or
`SCANNER_AZURE_INSECURE_REASON` (required in `staging` and `production`), or its host is in the
trusted network of the deployment (`TRANSPORT_TRUSTED_HOSTS`). Every exception is warned about once
and listed in the health output (`transport-exceptions`, a health check of `@leyyo/core`, not one of this package).

## The verdict

`scanObject({ bucket, key, version? })` reads the index tag `Malware Scanning scan result`
(`SCANNER_AZURE_RESULT_TAG`) with `getTags`, of `version` (a blob version id) when given:

| Tag value                         | Result                                                    |
| --------------------------------- | --------------------------------------------------------- |
| `No threats found`                | `clean`                                                   |
| `Malicious`                       | `infected`, with no threat names (the tag carries none)   |
| no tag yet                        | `pending` (with `waitMs`, looked at again every `pollMs`) |
| `Error`, `Not scanned`, any other | `ScannerSystemError` with the value as `reason`           |

The values are compared without case; they are those of the
[Defender documentation](https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning).
Index tags are not tamper-proof: whoever may write tags on the account may write a clean verdict, so
the SAS of an upload never carries the tags permission (`t`) and an uploader's role never
`.../blobs/tags/write`.
Defender's names of the threats are in its alert and its Event Grid event, which the driver reads
too (next section).

## The Event Grid event

With an Event Grid topic set in the Defender settings of the account, every scan result is sent as
`Microsoft.Security.MalwareScanningResult`
([Defender documentation](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-storage-configure-malware-scan)),
in the Event Grid schema (`eventType`, `data`) or, by the subscription's delivery schema, in the
CloudEvents schema (`type`, `data`). `verdictOf(event)` and `scanners.receive(event)` read one
event, as an object or as its JSON:

| `data.scanResultType`             | Verdict                                                                               |
| --------------------------------- | ------------------------------------------------------------------------------------- |
| `No threats found`                | `result`: `clean`                                                                     |
| `Malicious`                       | `result`: `infected`, the names of `data.scanResultDetails.malwareNamesFound`         |
| `Not Scanned`, `Error`, any other | `error`: `ScannerSystemError`, the result as `reason`, `notScannedReason` as `detail` |

The object comes from `data.blobUri`: the container, the key (decoded) and `versionid`; on Azurite
and other hosts given by address the first path segment is the account and is skipped. Other events
are `undefined`; a result without a blob URL or a result type is `leyyo.scanner.invalid-event`.

Event Grid delivers an array of events: loop over it, `receive` takes one (an array is
`leyyo.scanner.event-array`). Leyyo has no route; the application's webhook answers the
subscription handshake with `ScannerAzure.validationOf(body)` first (Event Grid schema; the
CloudEvents schema validates with an `OPTIONS` request the route answers with
`WebHook-Allowed-Origin`), and should be protected with Entra ID as Microsoft advises:

```ts
app.post('/events/malware', async (req, res) => {
  const validation = ScannerAzure.validationOf(req.body);
  if (validation !== undefined) return res.status(200).json(validation);
  for (const event of [req.body].flat()) await scanners.receive(event); // a failure: 500, redelivered
  res.sendStatus(200);
});
```

## Errors

| What happened                                                    | Error                                                 |
| ---------------------------------------------------------------- | ----------------------------------------------------- |
| the blob, its version or its container does not exist            | `ScannerSystemError`, `reason: 'object-not-found'`    |
| the watched container does not exist (opening, the health check) | `ScannerSystemError`, `reason: 'container-not-found'` |
| throttled: `ServerBusy`, 429, 503                                | `ScannerQuotaError`                                   |
| `OperationTimedOut`, 504, a call longer than `timeoutMs`         | `ScannerTimeoutError`                                 |
| `REQUEST_SEND_ERROR`, refused, reset, unknown host               | `ScannerUnavailableError`                             |
| anything else, failed authentication and missing permissions too | `ScannerSystemError`                                  |

Only `ScannerUnavailableError` marks the connection down. The fields of the library's errors (its
request, with a SAS in the URL) are kept as sensitive values of the error, never in its params or a
log line (scanner-t121).

## Tests

The unit tests fake `getTags` and `exists` of the Blob client. The shared suite of
`@leyyo/scanner/testing` (`content: false`) and the tests of `pending`, an `Error` result and a
missing blob run against a Blob service when `SCANNER_AZURE_CONNECTION_STRING` is set, and are
skipped otherwise. Azurite has no Defender but keeps blob index tags, so the tests write the blob and
then the tag themselves. Locally `ly-azurite` of the leyyo catalog, with its full connection
string (`UseDevelopmentStorage=true` means Azurite's own ports, not those of `ly-azurite`):
`SCANNER_AZURE_CONNECTION_STRING=DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:40000/devstoreaccount1;QueueEndpoint=http://127.0.0.1:40001/devstoreaccount1;TableEndpoint=http://127.0.0.1:40002/devstoreaccount1;`,
`SCANNER_AZURE_CONTAINER=leyyo-scanner-test` (the tests create it).
