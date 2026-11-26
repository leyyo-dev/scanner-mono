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

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

# @leyyo/scanner-azure

The Azure driver of the Leyyo scanners (`@leyyo/scanner`): the verdict of
[Microsoft Defender for Storage malware scanning](https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning)
on a stored blob, read from the blob index tag Defender writes after its scan. It scans no content
(`canScan` is `false`); `scanObject` reads the verdict. It uses `@azure/storage-blob` (re-exported
as `azure`, `@azure/identity` as `azureIdentity`) and the Entra ID credentials of
`@leyyo/cloud-azure`.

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

`.configure(...)` takes `container` (required), one way to the account (`connectionString`; or
`url` with a SAS, with `credential` of the code, or with the Entra ID fields of
`@leyyo/cloud-azure`: `tenantId`, `clientId`, `clientSecret`, `clientCertificatePath`,
`clientCertificatePassword`, `federatedTokenFile`, `managedIdentityClientId`, `authorityHost`;
`DefaultAzureCredential` without any) and `timeoutMs`. More than one way, or none, is a
`DeveloperError` at open (`leyyo.scanner.azure.repeated-credential`, `.missing-account`).
`.native(...)` takes the pipeline options of the client (retries, proxy, user agent).

| Key                                          | Field               | Default                  | Changes while running              |
| -------------------------------------------- | ------------------- | ------------------------ | ---------------------------------- |
| `SCANNER_AZURE_CONTAINER`                    | `container`         | none                     | never (sealed)                     |
| `SCANNER_AZURE_CONNECTION_STRING`            | `connectionString`  | none                     | never (sealed, secret)             |
| `SCANNER_AZURE_URL`                          | `url`               | none                     | never (sealed, secret)             |
| `SCANNER_AZURE_TENANT_ID`, `_CLIENT_ID`, ... | the Entra ID fields | `DefaultAzureCredential` | never (sealed; secrets secret)     |
| `SCANNER_AZURE_TIMEOUT_MS`                   | `timeoutMs`         | 30000 (`0`: none)        | a tuning field; applies on restart |

A connection named `archive` reads `SCANNER_AZURE_ARCHIVE_*`. The Azure library reads no variable of
its own, so there are no aliases. `container` is the container the health check asks for; every
`scanObject` call names its own container in the object's `bucket`.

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
Index tags are not tamper-proof: whoever may write tags on the account may write a clean verdict.
Defender's names of the threats are in its alert and its Event Grid event
(`Microsoft.Security.MalwareScanningResult`); reading the verdict from that event is a later step,
not part of this driver yet.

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
log line.

## Tests

The unit tests fake `getTags` and `exists` of the Blob client. The shared suite of
`@leyyo/scanner/testing` (`content: false`) and the tests of `pending`, an `Error` result and a
missing blob run against a Blob service when `SCANNER_AZURE_CONNECTION_STRING` is set, and are
skipped otherwise. Azurite has no Defender but keeps blob index tags, so the tests write the blob and
then the tag themselves. Locally `my-azurite` of the Docker catalog:
`SCANNER_AZURE_CONNECTION_STRING=UseDevelopmentStorage=true`,
`SCANNER_AZURE_CONTAINER=leyyo-scanner-test` (the tests create it).
