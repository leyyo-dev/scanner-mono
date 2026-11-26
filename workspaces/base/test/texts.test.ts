import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  ScannerQuotaError,
  ScannerSystemError,
  ScannerTimeoutError,
  ScannerUnavailableError,
  ScanTooLargeError,
  ScanVerdictItems,
} from '@leyyo/scanner';
import en from '../src/assets/i18n/en.json' with { type: 'json' };

// Every exported error class, validator and literal has an en text (the leyyo `txt` rule).
const texts = en as Record<string, Record<string, string> | undefined>;

describe('en texts', () => {
  test('[scanner-t27] every error class and the validator with its variants have a text', () => {
    const errors = texts['leyyo.scanner.error'] ?? {};
    const classes = [
      ScannerQuotaError,
      ScannerSystemError,
      ScannerTimeoutError,
      ScannerUnavailableError,
      ScanTooLargeError,
    ];
    for (const cls of classes) {
      assert.equal(typeof errors[cls.name], 'string', cls.name);
    }
    const rules = [
      'IsVirusFree',
      'IsVirusFree#infected',
      'IsVirusFree#pending',
      'IsVirusFree#not-scanned',
    ];
    testMatch.same(Object.keys(errors).sort(), [...classes.map((c) => c.name), ...rules].sort());
  });

  test('[scanner-t28] every verdict has a text', () => {
    const verdicts = texts['leyyo.scanner.ScanVerdict'] ?? {};
    testMatch.same(Object.keys(verdicts).sort(), [...ScanVerdictItems].sort());
  });
});
