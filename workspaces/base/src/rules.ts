import { defineValidator, type ErrorParams } from '@leyyo/core';
import { FQN } from './leyyo/namespace.ts';
import { ScanVerdictItems } from './scan-verdict.ts';
import type { ScanResult } from './types.ts';

/** Whether every item of a value is a text. */
function isTexts(value: unknown): value is readonly string[] {
  return Array.isArray(value) && value.every((i) => typeof i === 'string');
}

/**
 * Whether a value is the result of a scan: a known verdict, the threats and at least one engine
 * that scanned it (a result no engine gave is not a scan).
 */
function isScanResult(value: unknown): value is ScanResult {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const { verdict, threats, engines } = value as Partial<Record<keyof ScanResult, unknown>>;
  return (
    (ScanVerdictItems as readonly unknown[]).includes(verdict) &&
    isTexts(threats) &&
    isTexts(engines) &&
    engines.length > 0
  );
}

/**
 * The result of a scan (`ScanResult`, what `scanners.scan` gives) that found no virus: `clean`
 * passes; `infected` fails (`#infected`); `pending`, a stored object whose scan has not ended,
 * fails (`#pending`); a missing value or anything that is not a scan result
 * fails too (`#not-scanned`), so a field that was never scanned is never taken as clean.
 */
export const IsVirusFree = defineValidator({
  fqn: FQN.of('IsVirusFree'),
  message: 'Must be free of viruses',
  variants: {
    infected: 'Contains a virus',
    pending: 'Is still being scanned for viruses',
    'not-scanned': 'Must be scanned for viruses',
  },
  // A missing result fails: unscanned content is never clean (fail closed).
  runOnEmpty: true,
  check: (value): ErrorParams | undefined => {
    if (!isScanResult(value)) {
      return { $variant: 'not-scanned' };
    }
    if (value.verdict === 'pending' && value.threats.length === 0) {
      return { $variant: 'pending' };
    }
    return value.verdict === 'clean' && value.threats.length === 0
      ? undefined
      : { $variant: 'infected' };
  },
});
