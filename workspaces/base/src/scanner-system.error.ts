import { BaseError, ErrorDef } from '@leyyo/core';
import { FQN } from './leyyo/namespace.ts';
import { SCANNER_INTERNAL_PARAMS } from './internal-params.ts';

/**
 * Any other failure of the scanner or of its library: an answer it could not read, an error it
 * reported, a connection dropped while the content was sent (500). Nothing was scanned, so the
 * content is never taken as clean.
 */
@ErrorDef(FQN, {
  message: 'Scanner {{connection}} failed ({{op}})',
  internalParams: SCANNER_INTERNAL_PARAMS,
})
export class ScannerSystemError extends BaseError {}
