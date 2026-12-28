import { ErrorDef, TooManyRequestsError } from '@leyyo/core';
import { FQN } from './leyyo/namespace.ts';
import { SCANNER_INTERNAL_PARAMS } from './internal-params.ts';

/**
 * The scanner refused the scan for now: too many scans at once, or a rate or quota of a scanning
 * service (429, `dsr.10.2`). The connection stays up. Nothing was scanned, so the content is never
 * taken as clean.
 */
@ErrorDef(FQN, {
  message: 'Scanner {{connection}} refused the scan: a limit was reached ({{op}})',
  internalParams: SCANNER_INTERNAL_PARAMS,
})
export class ScannerQuotaError extends TooManyRequestsError {}
