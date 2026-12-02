/**
 * The AWS S3 SDK of the driver, the only one of the process, for applications that need its
 * commands: `import { s3 } from '@leyyo/scanner-aws/sdk'`. Kept out of the main entry, so importing
 * the driver loads no SDK; the driver loads it when its connection opens.
 */
export * as s3 from '@aws-sdk/client-s3';
