import { ErrorDef, GatewayTimeoutError } from '@leyyo/core';
import { FQN } from './leyyo/namespace.ts';
import { SCANNER_INTERNAL_PARAMS } from './internal-params.ts';

/**
 * The scanner did not answer in time (504). The connection stays up; retrying later may help.
 * Nothing was scanned, so the content is never taken as clean.
 */
@ErrorDef(FQN, {
  message: 'Scanner {{connection}} did not answer in time ({{op}})',
  internalParams: SCANNER_INTERNAL_PARAMS,
})
export class ScannerTimeoutError extends GatewayTimeoutError {}
