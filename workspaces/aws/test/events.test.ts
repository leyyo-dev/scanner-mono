import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, connections } from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { scanners, ScannerSystemError } from '@leyyo/scanner';
import { ScannerAws } from '@leyyo/scanner-aws';

// The samples of the GuardDuty documentation, their placeholders filled:
// https://docs.aws.amazon.com/guardduty/latest/ug/monitor-with-eventbridge-s3-malware-protection.html

/** A scan result event of GuardDuty with this status, threats and skip reasons. */
function scanResult(
  status: string,
  scanStatus: string,
  threats: unknown = null,
  statusReasons: unknown = null,
): Record<string, unknown> {
  return {
    version: '0',
    id: '72c7d362-737a-6dce-fc78-9e27a0171419',
    'detail-type': 'GuardDuty Malware Protection Object Scan Result',
    source: 'aws.guardduty',
    account: '111122223333',
    time: '2024-02-28T01:01:01Z',
    region: 'us-east-1',
    resources: [
      'arn:aws:guardduty:us-east-1:111122223333:malware-protection-plan/b4c7f464ab3a4EXAMPLE',
    ],
    detail: {
      schemaVersion: '1.0',
      scanStatus,
      resourceType: 'S3_OBJECT',
      s3ObjectDetails: {
        bucketName: 'amzn-s3-demo-bucket',
        objectKey: 'uploads/report.pdf',
        eTag: 'ASIAI44QH8DHBEXAMPLE',
        versionId: 'd41d8cd98f00b204e9800998eEXAMPLE',
        s3Throttled: false,
      },
      scanResultDetails: { scanResultStatus: status, threats, statusReasons },
    },
  };
}

const object = {
  bucket: 'amzn-s3-demo-bucket',
  key: 'uploads/report.pdf',
  version: 'd41d8cd98f00b204e9800998eEXAMPLE',
};

/** An attached AWS connection; reading events needs no open client. */
const attached = (): ScannerAws =>
  ScannerAws.create().configure({ bucket: 'amzn-s3-demo-bucket' }).attach();

afterEach(() => {
  connections.$testReset();
  scanners.$testReset();
  config.$testReset();
});

describe('GuardDuty EventBridge events', () => {
  test('[scanner-t93] NO_THREATS_FOUND is clean, with the object and its version', () => {
    const scanner = attached();
    assert.equal(scanner.canReadEvents, true);
    testMatch.same(scanner.verdictOf(scanResult('NO_THREATS_FOUND', 'COMPLETED')), {
      object,
      engine: 'main',
      result: { verdict: 'clean', threats: [], engines: ['main'] },
    });
  });

  test('[scanner-t94] THREATS_FOUND is infected with the names of the threats', () => {
    const threats = [
      {
        name: 'EICAR-Test-File (not a virus)',
        source: 'AMAZON',
        itemDetails: [{ hash: 'e3b0c442', itemPath: 'uploads/report.pdf' }],
      },
    ];
    const verdict = attached().verdictOf(scanResult('THREATS_FOUND', 'COMPLETED', threats));
    testMatch.same(verdict?.result, {
      verdict: 'infected',
      threats: ['EICAR-Test-File (not a virus)'],
      engines: ['main'],
    });
  });

  test('[scanner-t95] UNSUPPORTED, ACCESS_DENIED, FAILED and an unknown status are a ScannerSystemError with the status and the skip reasons', () => {
    const scanner = attached();
    const cases: [string, string, unknown, Record<string, unknown>][] = [
      ['UNSUPPORTED', 'SKIPPED', ['PASSWORD_PROTECTED'], { detail: 'PASSWORD_PROTECTED' }],
      [
        'ACCESS_DENIED',
        'SKIPPED',
        ['SSE_C_ENCRYPTED_OBJECT'],
        { detail: 'SSE_C_ENCRYPTED_OBJECT' },
      ],
      ['FAILED', 'FAILED', null, {}],
      ['SOMETHING_NEW', 'COMPLETED', null, {}],
    ];
    for (const [status, scanStatus, reasons, extra] of cases) {
      const verdict = scanner.verdictOf(scanResult(status, scanStatus, null, reasons));
      assert.ok(verdict !== undefined, status);
      assert.equal(verdict.result, undefined, status);
      assert.ok(verdict.error instanceof ScannerSystemError, status);
      testMatch.same(verdict.error.params, {
        connection: 'main',
        driver: 'aws',
        op: 'event',
        reason: status,
        ...extra,
      });
      testMatch.same(verdict.object, object);
    }
  });

  test('[scanner-t96] other events of GuardDuty and of other sources are undefined; an SQS body string is read once through the pool', async () => {
    const scanner = attached();
    const status = {
      ...scanResult('NO_THREATS_FOUND', 'COMPLETED'),
      'detail-type': 'GuardDuty Malware Protection Resource Status Active',
    };
    const tagFailed = {
      ...scanResult('NO_THREATS_FOUND', 'COMPLETED'),
      'detail-type': 'GuardDuty Malware Protection Post Scan Action Failed',
    };
    const s3Event = { ...scanResult('NO_THREATS_FOUND', 'COMPLETED'), source: 'aws.s3' };
    for (const other of [status, tagFailed, s3Event, { Records: [] }]) {
      assert.equal(scanner.verdictOf(other), undefined);
    }
    const body = JSON.stringify(scanResult('THREATS_FOUND', 'COMPLETED', [{ name: 'Trojan.X' }]));
    const verdict = await scanners.receive(body);
    assert.deepEqual(verdict?.result?.threats, ['Trojan.X']);
  });

  test('[scanner-t97] a scan result event without its object or status is leyyo.scanner.invalid-event, never clean', () => {
    const scanner = attached();
    const noBucket = scanResult('NO_THREATS_FOUND', 'COMPLETED');
    (noBucket['detail'] as { s3ObjectDetails: Record<string, unknown> }).s3ObjectDetails[
      'bucketName'
    ] = undefined;
    const noStatus = scanResult('NO_THREATS_FOUND', 'COMPLETED');
    (noStatus['detail'] as { scanResultDetails: Record<string, unknown> }).scanResultDetails = {};
    const noDetail = { ...scanResult('NO_THREATS_FOUND', 'COMPLETED'), detail: undefined };
    for (const event of [noBucket, noStatus, noDetail]) {
      assert.equal(
        testTool.codeOf(() => scanner.verdictOf(event)),
        'leyyo.scanner.invalid-event',
      );
    }
  });
});
