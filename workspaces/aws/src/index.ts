import './guard.ts';

export {
  SCANNER_AWS_STATUS_TAG,
  ScannerAws,
  ScannerAwsSetup,
  type ScannerAwsNative,
} from './aws.ts';
export {
  SCANNER_AWS_CONFIG,
  ScannerAwsConfig,
  type ScannerAwsOptions,
} from './config/aws.config.ts';
// The AWS S3 SDK of the driver; applications that need its commands import it from here.
export * as s3 from '@aws-sdk/client-s3';
