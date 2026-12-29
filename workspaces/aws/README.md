<!-- prettier-ignore-start -->
<!-- banner:start -->
```text
 ░███████  ░███████  ░██████  ░████████ ░████████  ░███████ ░██░████
░██       ░██    ░██      ░██ ░██    ░██░██    ░██░██    ░██░███
 ░███████ ░██        ░███████ ░██    ░██░██    ░██░█████████░██
       ░██░██    ░██░██   ░██ ░██    ░██░██    ░██░██       ░██
 ░███████  ░███████  ░█████░██░██    ░██░██    ░██ ░███████ ░██

 ░██████ ░██    ░██    ░██ ░███████
      ░██░██    ░██    ░██░██
 ░███████ ░██  ░████  ░██  ░███████
░██   ░██  ░██░██ ░██░██         ░██
 ░█████░██  ░███   ░███    ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 scanner
🟩 aws
🟩 guardduty
🟩 s3
🟩 antivirus
🟩 experimental

🟦 typescript

🟥 x-be-component
🟥 x-mr-child

Stability: experimental, no stability promise yet.

# @leyyo/scanner-aws

The AWS driver of the Leyyo scanners (`@leyyo/scanner`): the verdict of
[GuardDuty Malware Protection for S3](https://docs.aws.amazon.com/guardduty/latest/ug/gdu-malware-protection-s3.html)
on a stored object, read from the object tag GuardDuty writes after its scan. It scans no content
(`canScan` is `false`); `scanObject` reads the verdict. It uses the AWS SDK (`@aws-sdk/client-s3`,
re-exported as `s3` from the `/sdk` entry: `import { s3 } from '@leyyo/scanner-aws/sdk'`) and the
credentials of `@leyyo/cloud-aws`. The SDK loads when the connection opens, so importing the
driver loads nothing.

```ts
import { scanners } from '@leyyo/scanner';
import { SCANNER_AWS_CONFIG, ScannerAws } from '@leyyo/scanner-aws';

ScannerAws.configure(SCANNER_AWS_CONFIG); // `main`: SCANNER_AWS_*
ScannerAws.named('archive').configure({ bucket: 'prod-archive', region: 'eu-central-1' });

// After the upload: wait up to 10 s for GuardDuty's verdict.
const result = await scanners.scanObject({ bucket: 'prod-uploads', key }, { waitMs: 10_000 });
// result.verdict: 'clean' | 'infected' | 'pending'
```

Turn on tagging of scanned objects in the protection plan of the bucket ("Tag objects"); without it
GuardDuty writes no tag and every object stays `pending`. The role of the connection needs
`s3:GetObjectTagging` (and `s3:GetObjectVersionTagging` for versions) on the protected buckets and
`s3:ListBucket` on the watched bucket for the health check.

## Options

`.configure(...)` takes `bucket` (required), `region`, `endpoint`, `forcePathStyle`, `insecure` (the
exception from the transport policy, `{ reason }`; see below), `timeoutMs`
and the credential fields of `@leyyo/cloud-aws` (`accessKeyId`, `secretAccessKey`, `sessionToken`,
`profile`, `roleArn`, `roleSessionName`, `externalId`, `webIdentityTokenFile`); without them the
SDK's default chain (environment, profile, IRSA, instance role). `.native(...)` takes the other
client options of the AWS SDK (`maxAttempts`, `requestHandler`, ...).

| Key                                                                                                  | Field             | Default            | Changes while running              |
| ---------------------------------------------------------------------------------------------------- | ----------------- | ------------------ | ---------------------------------- |
| `SCANNER_AWS_BUCKET`                                                                                 | `bucket`          | none               | never (sealed)                     |
| `SCANNER_AWS_REGION`, else `AWS_REGION`                                                              | `region`          | the SDK's lookup   | never (sealed)                     |
| `SCANNER_AWS_ENDPOINT`, else `AWS_ENDPOINT_URL_S3` or `AWS_ENDPOINT_URL`                             | `endpoint`        | AWS's own          | never (sealed)                     |
| `SCANNER_AWS_FORCE_PATH_STYLE`                                                                       | `forcePathStyle`  | virtual-host style | never (sealed)                     |
| `SCANNER_AWS_INSECURE_REASON`                                                                        | `insecure.reason` | none               | never (sealed)                     |
| `SCANNER_AWS_ACCESS_KEY_ID`, `_SECRET_ACCESS_KEY`, `_SESSION_TOKEN`                                  | the keys          | the default chain  | never (sealed, secret)             |
| `SCANNER_AWS_PROFILE`, `_ROLE_ARN`, `_ROLE_SESSION_NAME`, `_EXTERNAL_ID`, `_WEB_IDENTITY_TOKEN_FILE` | the other sources | none               | never (sealed)                     |
| `SCANNER_AWS_TIMEOUT_MS`                                                                             | `timeoutMs`       | 30000 (`0`: none)  | a tuning field; applies on restart |

A connection named `archive` reads `SCANNER_AWS_ARCHIVE_*`. `bucket` is the bucket the health check
asks for (`HeadBucket`); every `scanObject` call names its own bucket in the object.

An `endpoint` is reported to the transport policy of `@leyyo/core` (`transportPolicy`, kind `aws`,
common-1660) when the connection opens; without one the SDK goes to AWS's own https endpoint and
nothing is reported. An `https://` endpoint goes anywhere, a loopback one (`http://localhost:9000`,
a MinIO on the machine) too. **Behaviour change (2026-12-03):** an `http://` endpoint off loopback
now fails the open with `leyyo.core.transport.refused`, in every environment, unless the connection
has an exception with its reason, `insecure: { reason }` or `SCANNER_AWS_INSECURE_REASON` (required
in `staging` and `production`), or its host is in the trusted network of the deployment
(`TRANSPORT_TRUSTED_HOSTS`). Requests are signed, so the secret never travels; the content of the
objects would. Every exception is warned about once and listed in the health output
(`transport-exceptions`, a health check of `@leyyo/core`, not one of this package).

## The verdict

`scanObject({ bucket, key, version? })` reads the tag `GuardDutyMalwareScanStatus`
(`SCANNER_AWS_STATUS_TAG`) with `GetObjectTagging`, of `version` when given:

| Tag value          | Result                                                    |
| ------------------ | --------------------------------------------------------- |
| `NO_THREATS_FOUND` | `clean`                                                   |
| `THREATS_FOUND`    | `infected`, with no threat names (the tag carries none)   |
| no tag yet         | `pending` (with `waitMs`, looked at again every `pollMs`) |
| `UNSUPPORTED`      | `ScannerSystemError`, `reason: 'UNSUPPORTED'`             |
| `ACCESS_DENIED`    | `ScannerSystemError`, `reason: 'ACCESS_DENIED'`           |
| `FAILED`           | `ScannerSystemError`, `reason: 'FAILED'`                  |
| any other value    | `ScannerSystemError` with the value as `reason`           |

The values are those of the
[GuardDuty documentation](https://docs.aws.amazon.com/guardduty/latest/ug/monitoring-malware-protection-s3-scans-gdu.html).
The tag is only as trustworthy as the rights to write it: whoever uploads with
`GuardDutyMalwareScanStatus: NO_THREATS_FOUND` set on the object gets `clean` until GuardDuty has
scanned it. So nobody but GuardDuty may write it: never give an uploader `s3:PutObjectTagging`, sign
no upload that leaves `x-amz-tagging` open, and deny the tag key in the policy of the bucket:

```json
{
  "Sid": "OnlyGuardDutyWritesTheScanStatus",
  "Effect": "Deny",
  "Principal": "*",
  "Action": ["s3:PutObjectTagging", "s3:PutObjectVersionTagging", "s3:PutObject"],
  "Resource": "arn:aws:s3:::uploads/*",
  "Condition": {
    "ForAnyValue:StringEquals": { "s3:RequestObjectTagKeys": "GuardDutyMalwareScanStatus" },
    "ArnNotEquals": { "aws:PrincipalArn": "arn:aws:iam::111122223333:role/guardduty-malware-scan" }
  }
}
```

A skipped or failed scan is never clean (scanner-t60, scanner-t95). GuardDuty's names of the threats
are in its finding and in its EventBridge event, which the driver reads too (next section).

## The EventBridge event

GuardDuty sends every scan result to the default event bus: `source` `aws.guardduty`,
`detail-type` `GuardDuty Malware Protection Object Scan Result`
([GuardDuty documentation](https://docs.aws.amazon.com/guardduty/latest/ug/monitor-with-eventbridge-s3-malware-protection.html)).
`verdictOf(event)` and `scanners.receive(event)` read it, as an object or as its JSON:

| `detail.scanResultDetails.scanResultStatus`         | Verdict                                                                            |
| --------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `NO_THREATS_FOUND`                                  | `result`: `clean`                                                                  |
| `THREATS_FOUND`                                     | `result`: `infected`, the names of `threats` (GuardDuty reports the first)         |
| `UNSUPPORTED`, `ACCESS_DENIED`, `FAILED`, any other | `error`: `ScannerSystemError`, the status as `reason`, `statusReasons` as `detail` |

The object is `detail.s3ObjectDetails` (`bucketName`, `objectKey`, `versionId`). Other events of
GuardDuty (resource status, post-scan action failed) and of other sources are `undefined`; a scan
result without its object or status is `leyyo.scanner.invalid-event`. Leyyo has no consumer: route
the event to SQS with a rule of the pattern
`{ "source": ["aws.guardduty"], "detail-type": ["GuardDuty Malware Protection Object Scan Result"] }`
and pass each message body (no input transformer: the event as it is):

```ts
import { ReceiveMessageCommand, DeleteMessageCommand, SQSClient } from '@aws-sdk/client-sqs';

const { Messages = [] } = await sqs.send(
  new ReceiveMessageCommand({ QueueUrl, WaitTimeSeconds: 20 }),
);
for (const m of Messages) {
  await scanners.receive(m.Body); // rejects when a listener fails: the message comes back
  await sqs.send(new DeleteMessageCommand({ QueueUrl, ReceiptHandle: m.ReceiptHandle }));
}
```

A Lambda target gets the event itself: `export const handler = (event) => scanners.receive(event);`.

## Errors

| What happened                                                              | Error                                              |
| -------------------------------------------------------------------------- | -------------------------------------------------- |
| the object or its version does not exist                                   | `ScannerSystemError`, `reason: 'object-not-found'` |
| the watched bucket does not exist (opening, the health check)              | `ScannerSystemError`, `reason: 'bucket-not-found'` |
| throttled: `SlowDown`, `Throttling*`, `TooManyRequestsException`, 429, 503 | `ScannerQuotaError`                                |
| `RequestTimeout`, 504, a call longer than `timeoutMs`                      | `ScannerTimeoutError`                              |
| refused, reset, unknown host                                               | `ScannerUnavailableError`                          |
| anything else, refusals of IAM and bad keys too                            | `ScannerSystemError`                               |

Only `ScannerUnavailableError` marks the connection down. The fields of the SDK's errors are kept as
sensitive values of the error, never in its params or a log line (scanner-t120).

## Tests

The unit tests fake `S3Client.send`. The shared suite (`scannerSuite` of `@leyyo/scanner-testing`,
`content: false`) and the tests of `pending`, a skipped scan and a missing object run against an S3
API when `SCANNER_AWS_BUCKET` is set, and are skipped otherwise. MinIO has no GuardDuty, so the
tests write the object and then the tag themselves. Locally `ly-minio` of the leyyo catalog:
`SCANNER_AWS_ENDPOINT=http://localhost:39000`, `SCANNER_AWS_REGION=us-east-1`,
`SCANNER_AWS_FORCE_PATH_STYLE=true`, `SCANNER_AWS_ACCESS_KEY_ID=leyyo`,
`SCANNER_AWS_SECRET_ACCESS_KEY=Foobar123!!`, `SCANNER_AWS_BUCKET=leyyo-scanner-test` (the tests create it).
