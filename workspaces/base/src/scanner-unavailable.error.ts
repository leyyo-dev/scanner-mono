import { ErrorDef, ServiceUnavailableError } from '@leyyo/core';
import { FQN } from './namespace.ts';

/**
 * The scanner cannot be reached: a refused or dropped connection, an unknown host, a connect that
 * timed out (503). The only class that marks an optional connection down (`dsr.10.1`). Nothing was
 * scanned, so the content is never taken as clean.
 */
@ErrorDef(FQN, { message: 'Scanner {{connection}} is unavailable ({{op}})' })
export class ScannerUnavailableError extends ServiceUnavailableError {}
