/**
 * OCF ownership transfer: make Homey the owner of a factory-reset Samsung
 * appliance and agree an OwnerPSK with it, without SmartThings and without a
 * cloud account.
 *
 * This is the one place the app writes under `/oic/sec`. It is destructive:
 * it takes the appliance out of SmartThings, and a bad write to a security
 * resource can wedge the appliance's security stack. It is opt-in, and the
 * pairing screen warns about both before it runs.
 *
 * The flow is the manufacturer-certificate Owner Transfer Method (OTM), the
 * standards-based method Samsung appliances advertise (doxm `oxms` includes
 * `2`, `OIC_MANUFACTURER_CERTIFICATE`). It follows the Apache-2.0 IoTivity
 * reference (`ownershiptransfermanager.c` and the resource handlers it
 * talks to), and has NOT been exercised against a real appliance.
 *
 * The sequence, in the reference's order:
 *
 *   plaintext   read doxm and pstat (preconditions; nothing is written yet)
 *   plaintext   POST doxm   oxmsel
 *   plaintext   POST pstat  operation mode
 *   cert DTLS   POST doxm   devowneruuid
 *   cert DTLS   POST cred   owner credential (empty key: both ends derive it)
 *   PSK DTLS    POST acl    owner ACL
 *   PSK DTLS    POST doxm   owned
 *   PSK DTLS    POST pstat  twice, into normal operation
 *
 * The OwnerPSK never travels on the wire. The certificate session ends after
 * the credential, and the handshake of the PSK session is the proof both
 * ends hold the same key; it comes before the appliance is marked owned, so
 * a key that does not match leaves it unowned instead of owned by a key
 * nobody has.
 *
 * Appliances speak one of two generations of the security resources, told
 * apart by what pstat reports (see {@link planOnboarding}). The OIC 1.1
 * forms (`/oic/sec/acl`, pstat `cm` and `isop`) are the ones in Samsung's own
 * IoTivity tree and were checked against it line by line. The OCF 1.0 forms
 * (`/oic/sec/acl2`, pstat `dos`) are from the later upstream reference.
 *
 * Every write in the sequence is safe to repeat (the handlers set state,
 * they do not append), so an unacknowledged one is retransmitted.
 */
import { X509Certificate } from 'node:crypto';

import { Encoder } from 'cbor-x';

import { localSourcePort } from './channel';
import {
  ClientCredential,
  PskSecret,
  dtlsCredential,
  loadCredential,
  normalizePskIdentity,
  uuidFromSubject,
} from './credentials';
import { OcfClient } from './ocf';
import { DoxmState, readDoxmState, readPlaintext, writePlaintext } from './plaintext';

const cbor = new Encoder({ useRecords: false, mapsAsObjects: true, variableMapSize: true });

/** `OIC_MANUFACTURER_CERTIFICATE`: the OTM this uses. */
export const MFGCERT_OXM = 2;
/** `GetOxmString(OIC_MANUFACTURER_CERTIFICATE)`, the OwnerPSK derivation label. */
export const MFGCERT_LABEL = 'oic.sec.doxm.mfgcert';
/** `OWNER_PSK_LENGTH_128`: OwnerPSK length in bytes. */
export const OWNER_PSK_LENGTH = 16;
/** `SYMMETRIC_PAIR_WISE_KEY`. */
const CREDTYPE_SYMMETRIC_PAIR_WISE = 1;
/** `PERMISSION_FULL_CONTROL` (CRUDN). */
const PERMISSION_FULL_CONTROL = 31;
/** OCF device-onboarding states (`pstat.dos.s`). */
const DOS_RFOTM = 1;
const DOS_RFPRO = 2;
const DOS_RFNOP = 3;
/** `TAKE_OWNER`, the bit of OIC 1.1 pstat `cm` that says an owner may be set. */
const CM_TAKE_OWNER = 0x2;

const OIC_SEC_DOXM = '/oic/sec/doxm';
const OIC_SEC_PSTAT = '/oic/sec/pstat';
const OIC_SEC_CRED = '/oic/sec/cred';
const OIC_SEC_ACL = '/oic/sec/acl';
const OIC_SEC_ACL2 = '/oic/sec/acl2';

/**
 * How long the claim on doxm may take. Samsung's handler can hold that
 * request while it asks for confirmation at the appliance itself.
 */
const CLAIM_TIMEOUT_MS = 60000;

/** The raw 16 bytes an OCF UUID string stands for. Throws on a non-UUID. */
export function uuidBytes(uuid: string): Buffer {
  return Buffer.from(normalizePskIdentity(uuid).replace(/-/g, ''), 'hex');
}

// -- payload builders (one per POST in the sequence) --------------------------
// Property names and shapes are IoTivity's SVR CBOR encoders; UUIDs are the
// canonical 8-4-4-4-12 text form.

/** Select the ownership-transfer method: plaintext POST to doxm. */
export function selectOxmPayload(oxm: number = MFGCERT_OXM): { oxmsel: number } {
  return { oxmsel: oxm };
}

/** Claim ownership: our UUID as `devowneruuid`. */
export function setOwnerPayload(ownerUuid: string): { devowneruuid: string } {
  return { devowneruuid: ownerUuid };
}

/** Echo the operation mode the device advertised in its pstat. */
export function operationModePayload(om: number): { om: number } {
  return { om };
}

/**
 * The owner credential the appliance stores for us: a pairwise symmetric key
 * subject to our UUID, with EMPTY private data — the appliance fills in the
 * OwnerPSK it derived from the OTM session, so the key is never transmitted.
 */
export function ownerCredPayload(ownerUuid: string): {
  creds: Array<{
    credid: number;
    subjectuuid: string;
    credtype: number;
    privatedata: { encoding: string; data: Buffer };
  }>;
  rowneruuid: string;
} {
  return {
    creds: [
      {
        credid: 1,
        subjectuuid: ownerUuid,
        credtype: CREDTYPE_SYMMETRIC_PAIR_WISE,
        // Raw key data is a CBOR byte string; empty, for the appliance to fill.
        privatedata: { encoding: 'oic.sec.encoding.raw', data: Buffer.alloc(0) },
      },
    ],
    rowneruuid: ownerUuid,
  };
}

/** The owner ACL, OCF 1.0 form: one ACE granting us full control of every resource. */
export function ownerAclPayload(ownerUuid: string): object {
  return {
    aclist2: [
      {
        aceid: 1,
        subject: { uuid: ownerUuid },
        resources: [{ href: '*', if: ['*'], rt: ['*'], wc: '*' }],
        permission: PERMISSION_FULL_CONTROL,
      },
    ],
    rowneruuid: ownerUuid,
  };
}

/**
 * The owner ACL, OIC 1.1 form (`GenerateOwnerAcl` through `AclToCBORPayload`
 * in Samsung's tree): the ACE list sits under `aclist.aces`, the subject is
 * a bare UUID, and the wildcard resource names its type and interface.
 */
export function legacyOwnerAclPayload(ownerUuid: string): object {
  return {
    aclist: {
      aces: [
        {
          subjectuuid: ownerUuid,
          resources: [{ href: '*', rt: ['*'], if: ['*'] }],
          permission: PERMISSION_FULL_CONTROL,
        },
      ],
    },
    rowneruuid: ownerUuid,
    rt: ['oic.r.acl'],
    if: ['oic.if.baseline'],
  };
}

/**
 * Finish ownership on doxm: owned, and us as resource owner. The owner is
 * repeated because the appliance only accepts `owned` from the owner it
 * recorded.
 */
export function finalizeDoxmPayload(ownerUuid: string): { owned: true; devowneruuid: string; rowneruuid: string } {
  return { owned: true, devowneruuid: ownerUuid, rowneruuid: ownerUuid };
}

/** pstat: RFOTM -> RFPRO, clearing the take-owner transfer-method bit. */
export function toRfproPayload(): { dos: { s: number }; tm: number } {
  return { dos: { s: DOS_RFPRO }, tm: 0 };
}

/** pstat: RFPRO -> RFNOP (normal operation). */
export function toRfnopPayload(): { dos: { s: number } } {
  return { dos: { s: DOS_RFNOP } };
}

// -- which generation of the security resources -------------------------------

/** The generation of OCF security resources an appliance speaks. */
export type SecurityDialect = 'oic1.1' | 'ocf1.0';

/** The writable properties of an OIC 1.1 pstat, as every POST to it carries them. */
export interface LegacyPstat {
  isop: boolean;
  cm: number;
  tm: number;
  om: number;
}

/** What the transfer writes for one appliance, decided from its pstat before anything is written. */
export interface OnboardingPlan {
  dialect: SecurityDialect;
  /** The plaintext pstat write that sets the operation mode, when there is one. */
  selectMode?: object;
  aclHref: string;
  acl(ownerUuid: string): object;
  /** The pstat writes that end the transfer, in order: provisioned, then normal operation. */
  finish: [object, object];
}

/**
 * Decide from a plaintext pstat which generation the appliance speaks, that
 * it is in a state ownership can start from, and what each pstat write will
 * be. Throws an {@link OwnershipPreconditionError}; pure, and run before the
 * first write, so an appliance the app does not understand is left alone.
 *
 * OCF 1.0 reports the onboarding state as `dos.s`, and must be in RFOTM.
 * OIC 1.1 has no `dos`: it reports `isop` and the mode bits `cm`, and `cm`
 * must carry TAKE_OWNER (the reference refuses otherwise). There the
 * operation mode is the supported mode `sm`, and every pstat POST carries
 * the whole writable set, with `cm` losing TAKE_OWNER and then `isop` set.
 * Sending `dos` to such an appliance would be answered as a success and
 * change nothing.
 */
export function planOnboarding(pstat: unknown): OnboardingPlan {
  const record = (pstat && typeof pstat === 'object' ? pstat : {}) as Record<string, unknown>;
  const int = (value: unknown): number | undefined =>
    typeof value === 'number' && Number.isInteger(value) ? value : undefined;

  const dos = record.dos as { s?: unknown } | undefined;
  if (dos && typeof dos === 'object' && int(dos.s) !== undefined) {
    if (dos.s !== DOS_RFOTM) {
      throw new OwnershipPreconditionError(`pstat is in onboarding state ${String(dos.s)}, not RFOTM`, 'not_ready');
    }
    const om = int(record.om);
    return {
      dialect: 'ocf1.0',
      selectMode: om === undefined ? undefined : operationModePayload(om),
      aclHref: OIC_SEC_ACL2,
      acl: ownerAclPayload,
      finish: [toRfproPayload(), toRfnopPayload()],
    };
  }

  const cm = int(record.cm);
  if (typeof record.isop === 'boolean' && cm !== undefined) {
    if ((cm & CM_TAKE_OWNER) === 0) {
      throw new OwnershipPreconditionError(`pstat cm ${cm} does not allow taking ownership`, 'not_ready');
    }
    // `sm` is one integer in Samsung's tree and a list elsewhere.
    const supported = Array.isArray(record.sm) ? int(record.sm[0]) : int(record.sm);
    const om = supported ?? int(record.om);
    if (om === undefined) {
      throw new OwnershipPreconditionError('pstat reports no operation mode', 'unknown_state');
    }
    const state: LegacyPstat = { isop: record.isop, cm, tm: int(record.tm) ?? 0, om };
    const provisioned: LegacyPstat = { ...state, cm: cm & ~CM_TAKE_OWNER };
    return {
      dialect: 'oic1.1',
      selectMode: state,
      aclHref: OIC_SEC_ACL,
      acl: legacyOwnerAclPayload,
      finish: [provisioned, { ...provisioned, isop: true }],
    };
  }

  throw new OwnershipPreconditionError(
    `pstat reports neither dos nor isop/cm (${Object.keys(record).join(',') || 'empty'})`,
    'unknown_state',
  );
}

// -- OwnerPSK derivation ------------------------------------------------------

/** A secure OCF session the ownership sequence drives. `OcfClient` satisfies it. */
export interface SecureOcf {
  read(href: string, options?: { query?: string[]; timeoutMs?: number }): Promise<unknown>;
  write(href: string, value: unknown, options?: { timeoutMs?: number; retransmit?: boolean }): Promise<unknown>;
  exportKey(label: string, seed: Buffer, length: number): Buffer;
}

/**
 * The 128-bit OwnerPSK, derived from the OTM session as IoTivity's
 * `CAGenerateOwnerPSK` does: the session's key block is the PRF secret, the
 * method string the label, and the owner and device UUIDs (16 raw bytes
 * each, owner first) the seed. `exportKey` does the session half; the
 * appliance derives the same bytes at its end.
 */
export function deriveOwnerPsk(client: SecureOcf, ownerUuid: string, deviceUuid: string): Buffer {
  const seed = Buffer.concat([uuidBytes(ownerUuid), uuidBytes(deviceUuid)]);
  return client.exportKey(MFGCERT_LABEL, seed, OWNER_PSK_LENGTH);
}

// -- the secure sequence, one function per session (testable) ----------------

export interface SecureProvisionResult {
  deviceUuid: string;
  /** The derived OwnerPSK, lowercase hex. */
  pskKey: string;
}

/**
 * The first authenticated half of ownership transfer, over the OTM
 * (certificate) session: claim ownership on doxm, read the device UUID,
 * derive the OwnerPSK, and write the owner credential. The appliance derives
 * and stores the same key when it takes that credential, and from then on
 * expects the owner on a PSK session, so the caller closes this one and runs
 * {@link completeOverSession} on a new session keyed with the result. Any
 * non-success answer throws (OcfResponseError from `write`).
 */
export async function claimOverSession(
  client: SecureOcf,
  ownerUuid: string,
  log: (message: string) => void = () => undefined,
): Promise<SecureProvisionResult> {
  log('claiming ownership on doxm');
  await client.write(OIC_SEC_DOXM, setOwnerPayload(ownerUuid), { timeoutMs: CLAIM_TIMEOUT_MS, retransmit: true });

  const doxm = (await client.read(OIC_SEC_DOXM)) as { deviceuuid?: unknown } | undefined;
  const deviceUuid = normalizePskIdentity(doxm?.deviceuuid);
  log(`device UUID ${deviceUuid}`);

  const ownerPsk = deriveOwnerPsk(client, ownerUuid, deviceUuid);

  log('writing owner credential');
  await client.write(OIC_SEC_CRED, ownerCredPayload(ownerUuid), { retransmit: true });

  return { deviceUuid, pskKey: ownerPsk.toString('hex') };
}

/**
 * The second half, over a session authenticated with the OwnerPSK: write the
 * owner ACL, mark the device owned, then bring it into normal operation with
 * the two pstat writes of its generation. Nothing here runs unless the PSK
 * handshake succeeded, so the appliance is never marked owned on a key we
 * could not prove we share.
 */
export async function completeOverSession(
  client: Pick<SecureOcf, 'write'>,
  ownerUuid: string,
  plan: OnboardingPlan,
  log: (message: string) => void = () => undefined,
): Promise<void> {
  const repeatable = { retransmit: true };
  log(`writing owner ACL to ${plan.aclHref}`);
  await client.write(plan.aclHref, plan.acl(ownerUuid), repeatable);
  log('marking the device owned');
  await client.write(OIC_SEC_DOXM, finalizeDoxmPayload(ownerUuid), repeatable);
  log('marking the device provisioned');
  await client.write(OIC_SEC_PSTAT, plan.finish[0], repeatable);
  log('entering normal operation');
  await client.write(OIC_SEC_PSTAT, plan.finish[1], repeatable);
}

/**
 * The OwnerPSK handshake failed after the appliance took the owner
 * credential: the two ends did not derive the same key, or the appliance did
 * not switch to its PSK suite. The appliance has not been marked owned.
 */
export class OwnerKeyRejectedError extends Error {
  constructor(cause: unknown) {
    super(`the appliance did not accept the derived OwnerPSK: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = 'OwnerKeyRejectedError';
  }
}

/**
 * The transfer stopped after the OwnerPSK was proven, somewhere between the
 * owner ACL and normal operation. The appliance may already be marked owned,
 * and this key is then the only way in: the caller must keep it.
 */
export class OwnershipIncompleteError extends Error {
  constructor(
    readonly deviceUuid: string,
    readonly psk: PskSecret,
    cause: unknown,
  ) {
    super(`ownership transfer did not finish: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = 'OwnershipIncompleteError';
  }
}

// -- orchestrator -------------------------------------------------------------

/** The appliance is in a state ownership transfer cannot start from. */
export class OwnershipPreconditionError extends Error {
  constructor(
    message: string,
    /** A key the pairing screen maps to a translated explanation. */
    readonly reason: 'owned' | 'no_mfgcert' | 'unreachable' | 'not_ready' | 'unknown_state',
  ) {
    super(message);
    this.name = 'OwnershipPreconditionError';
  }
}

/**
 * Check the plaintext doxm precondition for ownership transfer and throw an
 * {@link OwnershipPreconditionError} the pairing screen can translate: the
 * appliance must be unowned and must advertise the manufacturer-certificate
 * method. Pure, so the refusal path is unit-tested without a device.
 */
export function assertCanTakeOwnership(state: DoxmState): void {
  if (state.owned) {
    throw new OwnershipPreconditionError('the appliance is still owned; reset it to factory first', 'owned');
  }
  if (!state.oxms.includes(MFGCERT_OXM)) {
    throw new OwnershipPreconditionError(
      `the appliance does not offer manufacturer-certificate ownership transfer (oxms ${state.oxms.join(',') || 'none'})`,
      'no_mfgcert',
    );
  }
}

export interface TakeOwnershipOptions {
  host: string;
  /**
   * The coaps (DTLS) ports the appliance advertises for doxm, in the order
   * to try them. The first that completes the OTM handshake is used.
   */
  securePorts: readonly number[];
  /** The plaintext CoAP ports to ask, in order. The one that answers doxm is used throughout. */
  plaintextPorts?: readonly number[];
  /**
   * The owner's client certificate, presented during the OTM handshake. The
   * UUID in its subject becomes the appliance's owner, so it should be this
   * installation's own, not one shared with anyone else.
   */
  credential: ClientCredential;
  mfl?: boolean;
  earlierHosts?: readonly string[];
  log?: (message: string) => void;
}

export interface TakeOwnershipResult {
  deviceUuid: string;
  /** Store this as `store.psk`; the ordinary connection path then works. */
  psk: PskSecret;
  /** The secure port the transfer ran on. */
  securePort: number;
  dialect: SecurityDialect;
}

function assertChanged(what: string, code: number): void {
  if (code >> 5 !== 2) throw new Error(`the appliance refused ${what} (${code >> 5}.${String(code & 0x1f).padStart(2, '0')})`);
}

/**
 * Take ownership of the appliance at `host` and return the OwnerPSK to store.
 *
 * Preconditions are read first, in plain text, and nothing is written until
 * they hold: the device must be unowned, offer the manufacturer-certificate
 * method, and report a pstat this module knows how to drive. Then the method
 * and the operation mode are set in plain text, as the reference does, and an
 * OTM DTLS session is opened with the AES-128-CCM_8 certificate suite.
 * Ownership is claimed and the owner credential written over it; that
 * session is then closed and the transfer is finished over an ECDHE-PSK
 * session keyed with the derived OwnerPSK, from the same source port. An
 * {@link OwnerKeyRejectedError} means that second handshake failed and the
 * appliance was left unowned; an {@link OwnershipIncompleteError} means it
 * succeeded but a later write did not, and carries the key to keep.
 */
export async function takeOwnership(options: TakeOwnershipOptions): Promise<TakeOwnershipResult> {
  const log = options.log ?? (() => undefined);
  const ownerUuid = ownerUuidOf(options.credential);
  if (options.securePorts.length === 0) throw new Error('no secure port to take ownership on');

  // Preconditions, read only: unowned, offers manufacturer-certificate OTM,
  // and a pstat we know how to drive.
  let state: DoxmState;
  let pstat: unknown;
  try {
    state = await readDoxmState(options.host, options.plaintextPorts);
    pstat = await readPlaintext(options.host, OIC_SEC_PSTAT, { port: state.port });
  } catch (error) {
    throw new OwnershipPreconditionError(
      `could not read doxm and pstat from ${options.host}: ${(error as Error).message}`,
      'unreachable',
    );
  }
  assertCanTakeOwnership(state);
  const plan = planOnboarding(pstat);
  const plaintext = { port: state.port };
  log(`security resources: ${plan.dialect}, plaintext port ${state.port ?? 'default'}`);

  // Select the method, then the operation mode, in plain text before any
  // DTLS session.
  log('selecting manufacturer-certificate OTM');
  const selection = await writePlaintext(options.host, OIC_SEC_DOXM, cbor.encode(selectOxmPayload()), plaintext);
  assertChanged('the method selection', selection.code);
  if (plan.selectMode) {
    log('posting the operation mode');
    const mode = await writePlaintext(options.host, OIC_SEC_PSTAT, cbor.encode(plan.selectMode), plaintext);
    assertChanged('the operation mode', mode.code);
  }

  // Open the OTM session with the manufacturer-certificate ciphersuite, on
  // the first advertised port that completes the handshake.
  const endpoint = {
    host: options.host,
    maxFragmentLength: options.mfl ? (1024 as const) : undefined,
    localPort: localSourcePort(options.host, options.earlierHosts),
    handshakeTimeoutMs: 12000,
  };
  const certificate = loadCredential(options.credential);
  let otm: OcfClient | undefined;
  let securePort = options.securePorts[0];
  let refused: unknown;
  for (const port of options.securePorts) {
    log(`opening the ownership-transfer session on ${options.host}:${port}`);
    try {
      otm = await OcfClient.connect({ ...certificate, certSuite: 'ccm8', ...endpoint, port });
      securePort = port;
      break;
    } catch (error) {
      refused = error;
      log(`${options.host}:${port}: ${(error as Error).message}`);
    }
  }
  if (!otm) throw refused;

  let claimed: SecureProvisionResult;
  try {
    claimed = await claimOverSession(otm, ownerUuid, log);
  } finally {
    // The reference closes the OTM session here: the appliance now expects
    // the owner on its PSK suite.
    await otm.close().catch(() => undefined);
  }
  const psk: PskSecret = { pskIdentity: ownerUuid, pskKey: claimed.pskKey };

  // Reconnect with the OwnerPSK before anything marks the appliance owned.
  log('reconnecting with the OwnerPSK');
  let owner: OcfClient;
  try {
    owner = await OcfClient.connect({ ...dtlsCredential(psk), ...endpoint, port: securePort });
  } catch (error) {
    throw new OwnerKeyRejectedError(error);
  }
  try {
    await completeOverSession(owner, ownerUuid, plan, log);
  } catch (error) {
    throw new OwnershipIncompleteError(claimed.deviceUuid, psk, error);
  } finally {
    await owner.close().catch(() => undefined);
  }
  return { deviceUuid: claimed.deviceUuid, psk, securePort, dialect: plan.dialect };
}

/** The owner UUID, read from the subject of the owner's client certificate. */
function ownerUuidOf(credential: ClientCredential): string {
  const subject = new X509Certificate(credential.certPem).subject;
  const uuid = uuidFromSubject(subject);
  if (!uuid) throw new Error('the client certificate carries no UUID');
  return normalizePskIdentity(uuid);
}
