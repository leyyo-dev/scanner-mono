import { HookSet, type SourceHook } from '@leyyo/core';

/**
 * The hook of the scanner connections (`docs/hooks.md` of leyyo/common-mono): `opened` when a
 * connection opens, `closed` when it closes. Attached with `scanners.hook(...)`.
 */
export type ScannerHook = SourceHook;

/** The hooks attached with `scanners.hook(...)`; the base sends them its events. */
export const scannerHooks = new HookSet<ScannerHook>('scanner', '@leyyo/scanner');
