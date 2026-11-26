// leyyo-define:literal
const ITEMS = ['clean', 'infected'] as const;
/** What a scan found: no threat (`clean`) or at least one (`infected`). */
export type ScanVerdict = (typeof ITEMS)[number];
/** Every `ScanVerdict`, to iterate or validate. */
export const ScanVerdictItems: readonly [ScanVerdict, ...ScanVerdict[]] = ITEMS;
