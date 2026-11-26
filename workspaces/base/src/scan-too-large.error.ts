import { ContentTooLargeError, ErrorDef } from '@leyyo/core';
import { FQN } from './namespace.ts';

/**
 * The content is larger than the scanner takes (clamd's `StreamMaxLength`), so it was not scanned
 * (413). It is never taken as clean: the caller refuses the content or raises the scanner's limit.
 */
@ErrorDef(FQN, { message: 'The content is too large for scanner {{connection}} ({{op}})' })
export class ScanTooLargeError extends ContentTooLargeError {}
