// leyyo-define:literal
const ITEMS = ['clean', 'infected', 'pending'] as const;
/**
 * What a scan found: no threat (`clean`), at least one (`infected`), or no verdict yet (`pending`):
 * only `scanObject` answers `pending`, for an object the scanner has not finished.
 */
export type ScanVerdict = (typeof ITEMS)[number];
/** Every `ScanVerdict`, to iterate or validate. */
export const ScanVerdictItems: readonly [ScanVerdict, ...ScanVerdict[]] = ITEMS;
