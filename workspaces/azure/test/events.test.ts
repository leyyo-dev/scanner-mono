import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, connections } from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { scanners, ScannerSystemError } from '@leyyo/scanner';
import { ScannerAzure } from '@leyyo/scanner-azure';

// The samples of the Defender for Storage documentation, their placeholders filled:
// https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-storage-configure-malware-scan
// The CloudEvents form maps eventType to type (https://learn.microsoft.com/en-us/azure/event-grid/cloud-event-schema);
// the validation event: https://learn.microsoft.com/en-us/azure/event-grid/end-point-validation-event-grid-events-schema

const TOPIC =
  '/subscriptions/0000/resourceGroups/rg/providers/Microsoft.EventGrid/topics/malware-results';

/** A malware scanning result in the Event Grid schema. */
function scanResult(
  type: string,
  details: Record<string, unknown>,
  blobUri = 'https://acme.blob.core.windows.net/app-logs-storage/EICAR%20-%20simulating%20malware.txt',
): Record<string, unknown> {
  return {
    id: 'aaaa0000-bb11-2222-33cc-444444dddddd',
    subject:
      'storageAccounts/acme/containers/app-logs-storage/blobs/EICAR - simulating malware.txt',
    data: {
      correlationId: 'aaaa0000-bb11-2222-33cc-444444dddddd',
      blobUri,
      eTag: '0x000000000000000',
      scanFinishedTimeUtc: '2023-05-04T11:31:54.0481279Z',
      scanResultType: type,
      scanResultDetails: details,
    },
    eventType: 'Microsoft.Security.MalwareScanningResult',
    dataVersion: '1.0',
    metadataVersion: '1',
    eventTime: '2023-05-04T11:31:54.048375Z',
    topic: TOPIC,
  };
}

/** The same event in the CloudEvents schema. */
function cloudEvent(event: Record<string, unknown>): Record<string, unknown> {
  return {
    specversion: '1.0',
    type: event['eventType'],
    source: TOPIC,
    id: event['id'],
    time: event['eventTime'],
    subject: event['subject'],
    data: event['data'],
  };
}

const malicious = scanResult('Malicious', {
  malwareNamesFound: ['DOS/EICAR_Test_File'],
  sha256: 'AA11BB22CC33DD44EE55FF66AA77BB88CC99DD00',
});
const clean = scanResult('No threats found', { malwareNamesFound: [], sha256: 'BB22' });
const object = { bucket: 'app-logs-storage', key: 'EICAR - simulating malware.txt' };

/** An attached Azure connection; reading events needs no open client. */
const attached = (): ScannerAzure =>
  ScannerAzure.create()
    .configure({ container: 'uploads', connectionString: 'UseDevelopmentStorage=true' })
    .attach();

afterEach(() => {
  connections.$testReset();
  scanners.$testReset();
  config.$testReset();
});

describe('Defender Event Grid events', () => {
  test('[scanner-t98] No threats found is clean, Malicious infected with malwareNamesFound; the blob of blobUri, decoded', () => {
    const scanner = attached();
    assert.equal(scanner.canReadEvents, true);
    testMatch.same(scanner.verdictOf(clean), {
      object,
      engine: 'main',
      result: { verdict: 'clean', threats: [], engines: ['main'] },
    });
    testMatch.same(scanner.verdictOf(malicious), {
      object,
      engine: 'main',
      result: { verdict: 'infected', threats: ['DOS/EICAR_Test_File'], engines: ['main'] },
    });
  });

  test('[scanner-t99] the CloudEvents schema reads the same; a JSON string goes through the pool', async () => {
    const scanner = attached();
    testMatch.same(scanner.verdictOf(cloudEvent(malicious))?.result?.threats, [
      'DOS/EICAR_Test_File',
    ]);
    const verdict = await scanners.receive(JSON.stringify(cloudEvent(clean)));
    assert.equal(verdict?.result?.verdict, 'clean');
    // A CloudEvent is read by its type, never by an eventType field in it.
    const mixed = { ...cloudEvent(clean), type: 'Microsoft.Storage.BlobCreated' };
    assert.equal(scanner.verdictOf({ ...mixed, eventType: clean['eventType'] }), undefined);
  });

  test('[scanner-t100] Not Scanned and Error are a ScannerSystemError with the result and notScannedReason', () => {
    const scanner = attached();
    const notScanned = scanResult('Not Scanned', {
      notScannedReason: 'SAM259206: Not scanned - blob exceeded the maximum allowed size of 50 GB.',
    });
    const verdict = scanner.verdictOf(notScanned);
    assert.ok(verdict?.error instanceof ScannerSystemError);
    testMatch.same(verdict.error.params, {
      connection: 'main',
      driver: 'azure',
      op: 'event',
      reason: 'Not Scanned',
      detail: 'SAM259206: Not scanned - blob exceeded the maximum allowed size of 50 GB.',
    });
    const error = scanner.verdictOf(scanResult('Error', {}));
    assert.equal(error?.result, undefined);
    assert.equal(error?.error?.params['reason'], 'Error');
  });

  test('[scanner-t101] an Event Grid array is event-array (loop over it); other events are undefined; a result without its blob or type is invalid-event', () => {
    const scanner = attached();
    assert.equal(
      testTool.codeOf(() => scanner.verdictOf([clean])),
      'leyyo.scanner.event-array',
    );
    const created = { ...clean, eventType: 'Microsoft.Storage.BlobCreated' };
    const validation = {
      eventType: 'Microsoft.EventGrid.SubscriptionValidationEvent',
      data: { validationCode: 'x' },
    };
    for (const other of [created, validation, { type: 'x', specversion: '1.0' }]) {
      assert.equal(scanner.verdictOf(other), undefined);
    }
    for (const bad of [
      scanResult('Malicious', {}, 'not a url'),
      scanResult('Malicious', {}, 'https://acme.blob.core.windows.net/only-container'),
      scanResult('', {}),
    ]) {
      assert.equal(
        testTool.codeOf(() => scanner.verdictOf(bad)),
        'leyyo.scanner.invalid-event',
      );
    }
  });

  test('[scanner-t102] an Azurite blob URL drops its account; versionid gives the version', () => {
    const scanner = attached();
    const event = scanResult(
      'No threats found',
      {},
      'http://127.0.0.1:10000/devstoreaccount1/uploads/a/b%2Bc.png?versionid=2026-11-26T10:00:00.0000000Z',
    );
    testMatch.same(scanner.verdictOf(event)?.object, {
      bucket: 'uploads',
      key: 'a/b+c.png',
      version: '2026-11-26T10:00:00.0000000Z',
    });
  });

  test('[scanner-t103] validationOf answers the subscription validation of the Event Grid schema, as an array, a string or one event', () => {
    const body = [
      {
        id: '2d1781af-3a4c-4d7c-bd0c-e34b19da4e66',
        topic: '/subscriptions/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',
        subject: '',
        data: {
          validationCode: '512d38b6-c7b8-40c8-89fe-f46f9e9622b6',
          validationUrl: 'https://rp-eastus2.eventgrid.azure.net:553/eventsubscriptions/x/validate',
        },
        eventType: 'Microsoft.EventGrid.SubscriptionValidationEvent',
        eventTime: '2022-10-28T04:23:35.1981776Z',
        metadataVersion: '1',
        dataVersion: '1',
      },
    ];
    const answer = { validationResponse: '512d38b6-c7b8-40c8-89fe-f46f9e9622b6' };
    testMatch.same(ScannerAzure.validationOf(body), answer);
    testMatch.same(ScannerAzure.validationOf(JSON.stringify(body)), answer);
    testMatch.same(ScannerAzure.validationOf(body[0]), answer);
    for (const other of [[clean], clean, 'not json', null, [{ eventType: body[0]?.eventType }]]) {
      assert.equal(ScannerAzure.validationOf(other), undefined);
    }
  });
});

describe('the account', () => {
  test('[scanner-t104] a connection string with a url (a SAS or not) is two ways: leyyo.scanner.azure.repeated-credential', async () => {
    for (const url of [
      'https://acme.blob.core.windows.net/?sv=1&sig=x',
      'https://acme.blob.core.windows.net',
    ]) {
      const scanner = ScannerAzure.create('two')
        .configure({ container: 'uploads', connectionString: 'UseDevelopmentStorage=true', url })
        .attach();
      assert.equal(
        await testTool.rejectionCodeOf(() => scanner.connect()),
        'leyyo.scanner.azure.repeated-credential',
        url,
      );
      scanners.$testReset();
    }
  });
});
