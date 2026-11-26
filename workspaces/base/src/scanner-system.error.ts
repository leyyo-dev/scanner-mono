import { BaseError, ErrorDef } from '@leyyo/core';
import { FQN } from './namespace.ts';

/**
 * Any other failure of the scanner or of its library: an answer it could not read, an error it
 * reported, a connection dropped while the content was sent (500). Nothing was scanned, so the
 * content is never taken as clean.
 */
@ErrorDef(FQN, { message: 'Scanner {{connection}} failed ({{op}})' })
export class ScannerSystemError extends BaseError {}
