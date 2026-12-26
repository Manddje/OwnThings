/**
 * OCF ownership transfer: the payload builders, the OwnerPSK derivation, the
 * two halves of the authenticated sequence (certificate session, then
 * OwnerPSK session) over a scripted session, and the precondition refusals.
 * No device and no socket are involved — the DTLS session is a fake that
 * records the ordered reads and writes. Transfer against a real appliance
 * cannot be exercised in this environment.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { Encoder } from 'cbor-x';

import {
  MFGCERT_LABEL,
  OWNER_PSK_LENGTH,
  OwnershipPreconditionError,
  assertCanTakeOwnership,
  claimOverSession,
  completeOverSession,
  deriveOwnerPsk,
  finalizeDoxmPayload,
  legacyOwnerAclPayload,
  ownerAclPayload,
  ownerCredPayload,
  planOnboarding,
  selectOxmPayload,
  setOwnerPayload,
  toRfnopPayload,
  toRfproPayload,
  uuidBytes,
} from '../lib/protocol/otm';
import type { SecureOcf } from '../lib/protocol/otm';

const OWNER = '11111111-2222-3333-4444-555555555555';
const DEVICE = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

/** Records the ordered calls; `exportKey` returns deterministic bytes. */
class FakeSession implements SecureOcf {
  calls: Array<{
    op: 'read' | 'write';
    href: string;
    value?: unknown;
    options?: { timeoutMs?: number; retransmit?: boolean };
  }> = [];
  exported: Array<{ label: string; seed: string; length: number }> = [];
  constructor(private readonly reads: Record<string, unknown>) {}

  async read(href: string): Promise<unknown> {
    this.calls.push({ op: 'read', href });
    return this.reads[href];
  }

  async write(href: string, value: unknown, options?: { timeoutMs?: number; retransmit?: boolean }): Promise<unknown> {
    this.calls.push({ op: 'write', href, value, options });
    return {};
  }

  exportKey(label: string, seed: Buffer, length: number): Buffer {
    this.exported.push({ label, seed: seed.toString('hex'), length });
    // A stand-in for the PRF: a stable hash of the inputs, right length.
    const out = Buffer.alloc(length);
    for (let i = 0; i < length; i += 1) out[i] = (seed[i % seed.length] ^ label.charCodeAt(i % label.length) ^ i) & 0xff;
    return out;
  }
}

test('uuidBytes turns a UUID into its 16 raw bytes', () => {
  assert.deepEqual(
    [...uuidBytes(OWNER)],
    [0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55],
  );
  assert.equal(uuidBytes(OWNER).length, 16);
  assert.throws(() => uuidBytes('not-a-uuid'));
});

test('the payload builders match the OCF wire shapes', () => {
  assert.deepEqual(selectOxmPayload(), { oxmsel: 2 });
  assert.deepEqual(setOwnerPayload(OWNER), { devowneruuid: OWNER });
  assert.deepEqual(ownerCredPayload(OWNER), {
    creds: [
      {
        credid: 1,
        subjectuuid: OWNER,
        credtype: 1,
        privatedata: { encoding: 'oic.sec.encoding.raw', data: Buffer.alloc(0) },
      },
    ],
    rowneruuid: OWNER,
  });
  assert.deepEqual(ownerAclPayload(OWNER), {
    aclist2: [
      {
        aceid: 1,
        subject: { uuid: OWNER },
        resources: [{ href: '*', if: ['*'], rt: ['*'], wc: '*' }],
        permission: 31,
      },
    ],
    rowneruuid: OWNER,
  });
  assert.deepEqual(finalizeDoxmPayload(OWNER), { owned: true, devowneruuid: OWNER, rowneruuid: OWNER });
  assert.deepEqual(toRfproPayload(), { dos: { s: 2 }, tm: 0 });
  assert.deepEqual(toRfnopPayload(), { dos: { s: 3 } });
  // The owner credential must never carry key bytes on the wire.
  assert.equal(ownerCredPayload(OWNER).creds[0].privatedata.data.length, 0);
});

test('the empty owner key goes on the wire as a CBOR byte string', () => {
  const cbor = new Encoder({ useRecords: false, mapsAsObjects: true, variableMapSize: true });
  const encoded = cbor.encode(ownerCredPayload(OWNER).creds[0].privatedata);
  // The key "data" (0x64, then 'd' 'a' 't' 'a') followed by 0x40, a
  // zero-length byte string; 0x60 would be a text string, which is not what
  // raw key data is.
  assert.equal(encoded.subarray(-6).toString('hex'), '64' + '64617461' + '40');
});

test('the OIC 1.1 owner ACL has the shape Samsung\'s IoTivity encodes', () => {
  assert.deepEqual(legacyOwnerAclPayload(OWNER), {
    aclist: {
      aces: [
        {
          subjectuuid: OWNER,
          resources: [{ href: '*', rt: ['*'], if: ['*'] }],
          permission: 31,
        },
      ],
    },
    rowneruuid: OWNER,
    rt: ['oic.r.acl'],
    if: ['oic.if.baseline'],
  });
});

// What an unowned appliance of each generation reports in plaintext pstat.
const LEGACY_PSTAT = { isop: false, cm: 2, tm: 0, om: 3, sm: 4, deviceuuid: DEVICE, rowneruuid: '00000000-0000-0000-0000-000000000000' };
const OCF_PSTAT = { dos: { s: 1, p: false }, isop: false, cm: 2, tm: 0, om: 4, sm: 4 };

test('planOnboarding drives an OIC 1.1 appliance with cm and isop, never dos', () => {
  const plan = planOnboarding(LEGACY_PSTAT);
  assert.equal(plan.dialect, 'oic1.1');
  assert.equal(plan.aclHref, '/oic/sec/acl');
  assert.deepEqual(plan.acl(OWNER), legacyOwnerAclPayload(OWNER));
  // The operation mode is the supported mode, and every write carries the
  // whole writable set and nothing read-only (`sm` would be refused).
  assert.deepEqual(plan.selectMode, { isop: false, cm: 2, tm: 0, om: 4 });
  // TAKE_OWNER is cleared first, then the device is made operational.
  assert.deepEqual(plan.finish, [
    { isop: false, cm: 0, tm: 0, om: 4 },
    { isop: true, cm: 0, tm: 0, om: 4 },
  ]);
  assert.ok(!JSON.stringify(plan).includes('dos'));
});

test('planOnboarding keeps the other mode bits and accepts a list of supported modes', () => {
  const plan = planOnboarding({ isop: false, cm: 6, tm: 0, om: 3, sm: [4, 3] });
  assert.deepEqual(plan.finish[0], { isop: false, cm: 4, tm: 0, om: 4 });
});

test('planOnboarding drives an OCF 1.0 appliance with dos and acl2', () => {
  const plan = planOnboarding(OCF_PSTAT);
  assert.equal(plan.dialect, 'ocf1.0');
  assert.equal(plan.aclHref, '/oic/sec/acl2');
  assert.deepEqual(plan.acl(OWNER), ownerAclPayload(OWNER));
  assert.deepEqual(plan.selectMode, { om: 4 });
  assert.deepEqual(plan.finish, [toRfproPayload(), toRfnopPayload()]);
});

test('planOnboarding refuses an appliance that is not open to a new owner', () => {
  const notReady = (error: OwnershipPreconditionError) => error.reason === 'not_ready';
  // OIC 1.1 without TAKE_OWNER in cm; OCF 1.0 outside RFOTM.
  assert.throws(() => planOnboarding({ ...LEGACY_PSTAT, cm: 0 }), notReady);
  assert.throws(() => planOnboarding({ ...OCF_PSTAT, dos: { s: 3 } }), notReady);
});

test('planOnboarding refuses a pstat it does not understand', () => {
  const unknown = (error: OwnershipPreconditionError) => error.reason === 'unknown_state';
  assert.throws(() => planOnboarding({}), unknown);
  assert.throws(() => planOnboarding(undefined), unknown);
  assert.throws(() => planOnboarding({ isop: false, cm: 2 }), unknown);
});

test('deriveOwnerPsk uses the method label and owner++device seed', () => {
  const session = new FakeSession({});
  const key = deriveOwnerPsk(session, OWNER, DEVICE);
  assert.equal(key.length, OWNER_PSK_LENGTH);
  assert.equal(session.exported.length, 1);
  assert.equal(session.exported[0].label, MFGCERT_LABEL);
  assert.equal(session.exported[0].length, OWNER_PSK_LENGTH);
  assert.equal(session.exported[0].seed, uuidBytes(OWNER).toString('hex') + uuidBytes(DEVICE).toString('hex'));
  // Deterministic: the same inputs give the same key.
  assert.ok(deriveOwnerPsk(new FakeSession({}), OWNER, DEVICE).equals(key));
});

test('claimOverSession claims ownership and stops after the owner credential', async () => {
  const session = new FakeSession({ '/oic/sec/doxm': { deviceuuid: DEVICE } });
  const result = await claimOverSession(session, OWNER);

  assert.equal(result.deviceUuid, DEVICE);
  assert.equal(result.pskKey, deriveOwnerPsk(new FakeSession({}), OWNER, DEVICE).toString('hex'));

  // pstat was settled in plain text before the handshake, and nothing past
  // the credential runs on the certificate session: the ACL, `owned` and
  // the pstat writes wait for the OwnerPSK session.
  assert.deepEqual(
    session.calls.map((call) => `${call.op} ${call.href}`),
    [
      'write /oic/sec/doxm', // devowneruuid
      'read /oic/sec/doxm', // deviceuuid
      'write /oic/sec/cred', // owner credential
    ],
  );

  const writes = session.calls.filter((call) => call.op === 'write');
  assert.deepEqual(writes[0].value, setOwnerPayload(OWNER));
  assert.deepEqual(writes[1].value, ownerCredPayload(OWNER));
  // Both are resent when unacknowledged, and the claim may wait a minute
  // for a confirmation at the appliance.
  assert.deepEqual(writes[0].options, { timeoutMs: 60000, retransmit: true });
  assert.deepEqual(writes[1].options, { retransmit: true });
});

test('claimOverSession derives the key before it writes the credential', async () => {
  const session = new FakeSession({ '/oic/sec/doxm': { deviceuuid: DEVICE } });
  let exportedAtCredWrite = -1;
  const write = session.write.bind(session);
  session.write = async (href: string, value: unknown) => {
    if (href === '/oic/sec/cred') exportedAtCredWrite = session.exported.length;
    return write(href, value);
  };
  await claimOverSession(session, OWNER);
  assert.equal(exportedAtCredWrite, 1);
});

test('claimOverSession stops if a write is rejected', async () => {
  const session = new FakeSession({ '/oic/sec/doxm': { deviceuuid: DEVICE } });
  session.write = async (href: string) => {
    session.calls.push({ op: 'write', href });
    if (href === '/oic/sec/doxm') throw new Error('4.03 forbidden');
    return {};
  };
  await assert.rejects(claimOverSession(session, OWNER), /forbidden/);
  // It never reached the credential write, and derived no key.
  assert.ok(!session.calls.some((call) => call.href === '/oic/sec/cred'));
  assert.equal(session.exported.length, 0);
});

for (const [name, pstat, aclHref] of [
  ['OIC 1.1', LEGACY_PSTAT, '/oic/sec/acl'],
  ['OCF 1.0', OCF_PSTAT, '/oic/sec/acl2'],
] as const) {
  test(`completeOverSession finishes the transfer in the reference's order (${name})`, async () => {
    const plan = planOnboarding(pstat);
    const session = new FakeSession({});
    await completeOverSession(session, OWNER, plan);
    assert.deepEqual(
      session.calls.map((call) => `${call.op} ${call.href}`),
      [
        `write ${aclHref}`, // owner ACL
        'write /oic/sec/doxm', // owned
        'write /oic/sec/pstat', // provisioned
        'write /oic/sec/pstat', // normal operation
      ],
    );
    assert.deepEqual(
      session.calls.map((call) => call.value),
      [plan.acl(OWNER), finalizeDoxmPayload(OWNER), plan.finish[0], plan.finish[1]],
    );
    assert.ok(session.calls.every((call) => call.options?.retransmit === true));
    // The key comes from the certificate session, never from this one.
    assert.equal(session.exported.length, 0);
  });
}

test('completeOverSession does not mark the device owned if the ACL is refused', async () => {
  const session = new FakeSession({});
  session.write = async (href: string) => {
    session.calls.push({ op: 'write', href });
    if (href === '/oic/sec/acl') throw new Error('4.01 unauthorized');
    return {};
  };
  await assert.rejects(completeOverSession(session, OWNER, planOnboarding(LEGACY_PSTAT)), /unauthorized/);
  assert.ok(!session.calls.some((call) => call.href === '/oic/sec/doxm'));
});

test('assertCanTakeOwnership refuses an owned appliance', () => {
  assert.throws(
    () => assertCanTakeOwnership({ owned: true, oxms: [2] }),
    (error: OwnershipPreconditionError) => error.reason === 'owned',
  );
});

test('assertCanTakeOwnership refuses one without manufacturer-certificate OTM', () => {
  assert.throws(
    () => assertCanTakeOwnership({ owned: false, oxms: [0, 1] }),
    (error: OwnershipPreconditionError) => error.reason === 'no_mfgcert',
  );
});

test('assertCanTakeOwnership accepts an unowned mfgcert appliance', () => {
  assert.doesNotThrow(() => assertCanTakeOwnership({ owned: false, oxms: [2, 65282] }));
});
