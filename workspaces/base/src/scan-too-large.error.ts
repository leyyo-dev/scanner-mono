import { ContentTooLargeError, ErrorDef } from '@leyyo/core';
import { FQN } from './leyyo/namespace.ts';
import { SCANNER_INTERNAL_PARAMS } from './internal-params.ts';

/**
 * The content is larger than the scanner takes (clamd's `StreamMaxLength`), so it was not scanned
 * (413). It is never taken as clean: the caller refuses the content or raises the scanner's limit.
 */
@ErrorDef(FQN, {
  message: 'The content is too large for the {{connection}} scanner ({{op}})',
  internalParams: SCANNER_INTERNAL_PARAMS,
})
export class ScanTooLargeError extends ContentTooLargeError {}
