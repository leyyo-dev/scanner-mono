import { ErrorDef, GatewayTimeoutError } from '@leyyo/core';
import { FQN } from './namespace.ts';

/**
 * The scanner did not answer in time (504). The connection stays up; retrying later may help.
 * Nothing was scanned, so the content is never taken as clean.
 */
@ErrorDef(FQN, { message: 'Scanner {{connection}} did not answer in time ({{op}})' })
export class ScannerTimeoutError extends GatewayTimeoutError {}
