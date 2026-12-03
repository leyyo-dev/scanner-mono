import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { Field, parseInput, ValidationError } from '@leyyo/core';
import { IsVirusFree } from '@leyyo/scanner';

/** The upload a field of a DTO carries, with the result of its scan. */
class Upload {
  @Field('unknown')
  @IsVirusFree()
  scan: unknown;
}

/** The message and the validator of the violation of the field, `undefined` when it passes. */
function violation(value: unknown): string | undefined {
  try {
    parseInput<Upload>(value === undefined ? {} : { scan: value }, Upload);
    return undefined;
  } catch (e) {
    if (e instanceof ValidationError) {
      return e.items[0]?.message;
    }
    throw e;
  }
}

describe('IsVirusFree', () => {
  test('[scanner-t24] a clean scan result passes', () => {
    assert.equal(violation({ verdict: 'clean', threats: [], engines: ['main'] }), undefined);
  });

  test('[scanner-t25] an infected scan result fails with its message', () => {
    assert.equal(
      violation({ verdict: 'infected', threats: ['Eicar-Test-Signature'], engines: ['main'] }),
      'Contains a virus',
    );
  });

  test('[scanner-t26] a missing result or anything that is not a scan result fails as not scanned', () => {
    const notScanned = 'Must be scanned for viruses';
    for (const value of [
      undefined,
      null,
      'clean',
      { verdict: 'clean' },
      { verdict: 'clean', threats: [], engines: [] },
      { verdict: 'unknown', threats: [], engines: ['main'] },
      { verdict: 'clean', threats: [1], engines: ['main'] },
    ]) {
      assert.equal(violation(value), notScanned, JSON.stringify(value));
    }
  });
});
