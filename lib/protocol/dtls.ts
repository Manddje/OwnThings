/**
 * DTLS 1.2 client for the two profiles Samsung's OCF appliances speak:
 * TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 with a client certificate, and
 * TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 with a pre-shared key (TVs,
 * soundbars and appliances that refuse a self-signed certificate).
 *
 * Node.js has no DTLS, so this is a port of the pure-Python engine in
 * smartthings-local (`_dtls_base` and `_dtls_cert`, MIT). That engine's wire
 * decisions were read from the appliance firmware's Mbed TLS sources and
 * measured on hardware; they are kept as they are, including the ones that
 * look arbitrary:
 *
 * - P-256 only, one ciphersuite, no session ticket.
 * - Every record goes out in its own datagram. The firmware drops a second
 *   record that shares one.
 * - `max_fragment_length` is optional. Some washers, dryers, fridges and heat
 *   pumps leave Wi-Fi for seconds when a handshake flight does not fit one
 *   frame, and offering the extension makes them fragment it instead.
 * - A handshake we abandon ends with a fatal alert, which is what makes the
 *   appliance drop its half so a retry from the same port can succeed.
 *
 * The class does no I/O. Datagrams go in through `receive`, records come out
 * through `takeOutbound`, and the caller owns the socket and the clock.
 */
import {
  KeyObject,
  X509Certificate,
  createCipheriv,
  createDecipheriv,
  createECDH,
  createHash,
  createHmac,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';

import { DtlsError } from './errors';

const CT_CHANGE_CIPHER_SPEC = 20;
const CT_ALERT = 21;
const CT_HANDSHAKE = 22;
const CT_APPLICATION_DATA = 23;

const HT_CLIENT_HELLO = 1;
const HT_SERVER_HELLO = 2;
const HT_HELLO_VERIFY_REQUEST = 3;
const HT_CERTIFICATE = 11;
const HT_SERVER_KEY_EXCHANGE = 12;
const HT_CERTIFICATE_REQUEST = 13;
const HT_SERVER_HELLO_DONE = 14;
const HT_CERTIFICATE_VERIFY = 15;
const HT_CLIENT_KEY_EXCHANGE = 16;
const HT_FINISHED = 20;

const VERSION = Buffer.from([0xfe, 0xfd]);
const VERSION_1_0 = Buffer.from([0xfe, 0xff]);
const SUITE_CERTIFICATE = 0xc02b;
// TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8: the certificate suite OCF manufacturer
// -certificate ownership transfer runs over (IoTivity selects exactly this,
// with the anonymous suite disabled). Same ECDHE-ECDSA handshake as 0xc02b;
// only the record AEAD differs (AES-128-CCM with an 8-byte tag).
const SUITE_CERTIFICATE_CCM8 = 0xc0ae;
const SUITE_PSK = 0xc037;
const NAMED_CURVE_SECP256R1 = 0x0017;
const ECCURVETYPE_NAMED = 3;

const RECORD_HEADER = 13;
const HANDSHAKE_HEADER = 12;
const VERIFY_DATA_LEN = 12;
const MAX_SEQ = 2 ** 48 - 1;
const REPLAY_WINDOW = 64n;

// Bounds on what a hostile or broken peer can make us hold.
const MAX_HANDSHAKE_MESSAGE = 16384;
const MAX_PENDING_MESSAGES = 16;
const MAX_APPDATA = 256;
const MAX_HELLO_VERIFY = 5;
const MAX_CHAIN_CERTS = 8;

const ALERT_CLOSE_NOTIFY = 0;
const ALERT_WARNING = 1;
const ALERT_FATAL = 2;
const ALERT_HANDSHAKE_FAILURE = 40;

const GCM_KEY_LEN = 16;
const GCM_SALT_LEN = 4;
const GCM_EXPLICIT_LEN = 8;
const GCM_TAG_LEN = 16;

// AES-128-CCM with an 8-byte tag (RFC 6655). The key block is laid out like
// GCM's (no MAC keys; a 4-byte salt and an 8-byte explicit nonce per record),
// so only the tag length and the AEAD algorithm differ.
const CCM8_TAG_LEN = 8;

const CBC_MAC_LEN = 32;
const CBC_KEY_LEN = 16;
const CBC_BLOCK = 16;

// (hash, signature) pairs from RFC 5246 7.4.1.4.1, in the order measured to
// work: RSA+SHA256, ECDSA+SHA256, RSA+SHA1, ECDSA+SHA1.
const SIG_RSA = 1;
const SIG_ECDSA = 3;
const SIGNATURE_OFFER: ReadonlyArray<readonly [number, number]> = [
  [4, SIG_RSA],
  [4, SIG_ECDSA],
  [2, SIG_RSA],
  [2, SIG_ECDSA],
];
const HASHES: Record<number, string> = { 2: 'sha1', 4: 'sha256', 5: 'sha384', 6: 'sha512' };

/** RFC 6066 section 4 codes. 1024 is the largest that keeps a flight in one frame. */
const MFL_CODES: Record<number, number> = { 512: 1, 1024: 2, 2048: 3, 4096: 4 };
export type MaxFragmentLength = 512 | 1024 | 2048 | 4096;

type State =
  | 'start'
  | 'sent_hello'
  | 'sent_cookie_hello'
  | 'got_server_hello'
  | 'got_server_params'
  | 'sent_client_flight'
  | 'established';

/** TLS 1.2 PRF with SHA-256 (RFC 5246 section 5). */
export function prf(secret: Buffer, label: string, seed: Buffer, length: number): Buffer {
  const labelSeed = Buffer.concat([Buffer.from(label, 'ascii'), seed]);
  const hmac = (data: Buffer) => createHmac('sha256', secret).update(data).digest();
  const out: Buffer[] = [];
  let a = hmac(labelSeed);
  let produced = 0;
  while (produced < length) {
    const block = hmac(Buffer.concat([a, labelSeed]));
    out.push(block);
    produced += block.length;
    a = hmac(a);
  }
  return Buffer.concat(out).subarray(0, length);
}

/**
 * The key OCF ownership transfer derives from a DTLS session, exactly as
 * IoTivity's `CAsslGenerateOwnerPsk` does it. It is two PRF steps, not one:
 * first the session's key block is expanded from the master secret
 * (`"key expansion"`, server random then client random), then that whole key
 * block is the PRF secret for `label` and `seed`. Deriving straight from the
 * master secret gives different bytes, and the appliance would store a key
 * we do not hold.
 *
 * `keyBlockLength` is the length the reference expands for the negotiated
 * suite; see {@link ownerKeyBlockLength}.
 */
export function ownerKeyFromSession(
  session: { masterSecret: Buffer; clientRandom: Buffer; serverRandom: Buffer; keyBlockLength: number },
  label: string,
  seed: Buffer,
  length: number,
): Buffer {
  const keyBlock = prf(
    session.masterSecret,
    'key expansion',
    Buffer.concat([session.serverRandom, session.clientRandom]),
    session.keyBlockLength,
  );
  return prf(keyBlock, label, seed, length);
}

/**
 * The key-block length IoTivity's owner-key derivation expands for a suite:
 * `2 * (macKey + key + iv)` from its own table, which is not always the
 * length the record layer uses (for AES-128-GCM it counts a 32-byte MAC key
 * and a 12-byte IV). The appliance uses the same table, so ours must match
 * it and not the record layer.
 */
export function ownerKeyBlockLength(suite: number): number {
  switch (suite) {
    case SUITE_CERTIFICATE_CCM8:
      return 2 * (0 + 16 + 4);
    case SUITE_PSK:
      return 2 * (32 + 16 + 0);
    case SUITE_CERTIFICATE:
      return 2 * (32 + 16 + 12);
    default:
      throw new DtlsError(`no owner-key derivation for suite 0x${suite.toString(16)}`);
  }
}

/** Split a buffer of back-to-back DTLS records into one buffer per record. */
export function splitRecords(data: Buffer): Buffer[] {
  const out: Buffer[] = [];
  let offset = 0;
  while (offset + RECORD_HEADER <= data.length) {
    const end = offset + RECORD_HEADER + data.readUInt16BE(offset + 11);
    if (end > data.length) break;
    out.push(data.subarray(offset, end));
    offset = end;
  }
  return out;
}

function uint24(value: number): Buffer {
  return Buffer.from([(value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff]);
}

function uint16(value: number): Buffer {
  return Buffer.from([(value >> 8) & 0xff, value & 0xff]);
}

function handshakeHeader(
  type: number,
  total: number,
  msgSeq: number,
  fragOffset: number,
  fragLength: number,
): Buffer {
  return Buffer.concat([
    Buffer.from([type]),
    uint24(total),
    uint16(msgSeq),
    uint24(fragOffset),
    uint24(fragLength),
  ]);
}

/** RFC 6347 4.1.2 anti-replay sliding window, one per read epoch. */
class ReplayWindow {
  private bitmap = 0n;
  private highest = -1;

  /** Whether `seq` is a replay. Does not commit: only authentic records do. */
  isReplay(seq: number): boolean {
    if (seq > this.highest) return false;
    const offset = BigInt(this.highest - seq);
    return offset >= REPLAY_WINDOW || (this.bitmap & (1n << offset)) !== 0n;
  }

  accept(seq: number): void {
    if (seq > this.highest) {
      const jump = BigInt(seq - this.highest);
      const shift = jump > REPLAY_WINDOW ? REPLAY_WINDOW : jump;
      this.bitmap = ((this.bitmap << shift) | 1n) & ((1n << REPLAY_WINDOW) - 1n);
      this.highest = seq;
      return;
    }
    const offset = BigInt(this.highest - seq);
    if (offset < REPLAY_WINDOW) this.bitmap |= 1n << offset;
  }
}

/** AES-128-GCM records, RFC 5288 with DTLS 1.2 sequence numbering. */
class GcmTransform implements Transform {
  private readonly encKey: Buffer;
  private readonly decKey: Buffer;
  private readonly encSalt: Buffer;
  private readonly decSalt: Buffer;

  constructor(keyBlock: Buffer) {
    // RFC 5246 6.3 with no MAC keys: client key, server key, client salt,
    // server salt.
    this.encKey = keyBlock.subarray(0, 16);
    this.decKey = keyBlock.subarray(16, 32);
    this.encSalt = keyBlock.subarray(32, 36);
    this.decSalt = keyBlock.subarray(36, 40);
  }

  private static explicitNonce(epoch: number, seq: number): Buffer {
    const out = Buffer.alloc(8);
    out.writeUInt16BE(epoch, 0);
    out.writeUIntBE(seq, 2, 6);
    return out;
  }

  private static aad(epoch: number, seq: number, contentType: number, length: number): Buffer {
    const out = Buffer.alloc(13);
    out.writeUInt16BE(epoch, 0);
    out.writeUIntBE(seq, 2, 6);
    out[8] = contentType;
    out.writeUInt16BE(0xfefd, 9);
    out.writeUInt16BE(length, 11);
    return out;
  }

  protect(epoch: number, seq: number, contentType: number, payload: Buffer): Buffer {
    const explicit = GcmTransform.explicitNonce(epoch, seq);
    const cipher = createCipheriv('aes-128-gcm', this.encKey, Buffer.concat([this.encSalt, explicit]));
    cipher.setAAD(GcmTransform.aad(epoch, seq, contentType, payload.length));
    return Buffer.concat([explicit, cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
  }

  /** The plaintext, or undefined when the record is not authentic. */
  unprotect(epoch: number, seq: number, contentType: number, fragment: Buffer): Buffer | undefined {
    if (fragment.length < GCM_EXPLICIT_LEN + GCM_TAG_LEN) return undefined;
    // The explicit nonce is read from the record, not recomputed, so a peer
    // that numbers nonces apart from its sequence numbers still decrypts.
    const explicit = fragment.subarray(0, GCM_EXPLICIT_LEN);
    const sealed = fragment.subarray(GCM_EXPLICIT_LEN, fragment.length - GCM_TAG_LEN);
    const tag = fragment.subarray(fragment.length - GCM_TAG_LEN);
    try {
      const decipher = createDecipheriv(
        'aes-128-gcm',
        this.decKey,
        Buffer.concat([this.decSalt, explicit]),
      );
      decipher.setAAD(GcmTransform.aad(epoch, seq, contentType, sealed.length));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(sealed), decipher.final()]);
    } catch {
      return undefined;
    }
  }
}

/**
 * AES-128-CCM with an 8-byte tag, RFC 6655, the record protection of the
 * manufacturer-certificate ownership-transfer suite. The nonce and AAD are
 * built exactly as for GCM; only the AEAD and tag length change. Node's
 * CCM needs the plaintext length declared up front on the AAD call.
 */
export class Ccm8Transform implements Transform {
  private readonly encKey: Buffer;
  private readonly decKey: Buffer;
  private readonly encSalt: Buffer;
  private readonly decSalt: Buffer;

  constructor(keyBlock: Buffer) {
    this.encKey = keyBlock.subarray(0, 16);
    this.decKey = keyBlock.subarray(16, 32);
    this.encSalt = keyBlock.subarray(32, 36);
    this.decSalt = keyBlock.subarray(36, 40);
  }

  private static explicitNonce(epoch: number, seq: number): Buffer {
    const out = Buffer.alloc(8);
    out.writeUInt16BE(epoch, 0);
    out.writeUIntBE(seq, 2, 6);
    return out;
  }

  private static aad(epoch: number, seq: number, contentType: number, length: number): Buffer {
    const out = Buffer.alloc(13);
    out.writeUInt16BE(epoch, 0);
    out.writeUIntBE(seq, 2, 6);
    out[8] = contentType;
    out.writeUInt16BE(0xfefd, 9);
    out.writeUInt16BE(length, 11);
    return out;
  }

  protect(epoch: number, seq: number, contentType: number, payload: Buffer): Buffer {
    const explicit = Ccm8Transform.explicitNonce(epoch, seq);
    const cipher = createCipheriv(
      'aes-128-ccm',
      this.encKey,
      Buffer.concat([this.encSalt, explicit]),
      { authTagLength: CCM8_TAG_LEN },
    );
    cipher.setAAD(Ccm8Transform.aad(epoch, seq, contentType, payload.length), {
      plaintextLength: payload.length,
    });
    return Buffer.concat([explicit, cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
  }

  unprotect(epoch: number, seq: number, contentType: number, fragment: Buffer): Buffer | undefined {
    if (fragment.length < GCM_EXPLICIT_LEN + CCM8_TAG_LEN) return undefined;
    const explicit = fragment.subarray(0, GCM_EXPLICIT_LEN);
    const sealed = fragment.subarray(GCM_EXPLICIT_LEN, fragment.length - CCM8_TAG_LEN);
    const tag = fragment.subarray(fragment.length - CCM8_TAG_LEN);
    try {
      const decipher = createDecipheriv(
        'aes-128-ccm',
        this.decKey,
        Buffer.concat([this.decSalt, explicit]),
        { authTagLength: CCM8_TAG_LEN },
      );
      decipher.setAuthTag(tag);
      decipher.setAAD(Ccm8Transform.aad(epoch, seq, contentType, sealed.length), {
        plaintextLength: sealed.length,
      });
      return Buffer.concat([decipher.update(sealed), decipher.final()]);
    } catch {
      return undefined;
    }
  }
}

interface Transform {
  protect(epoch: number, seq: number, contentType: number, payload: Buffer): Buffer;
  unprotect(epoch: number, seq: number, contentType: number, fragment: Buffer): Buffer | undefined;
}

/**
 * AES-128-CBC with HMAC-SHA256, MAC-then-encrypt and an explicit IV: the
 * PSK suite's records. The firmware's Mbed TLS is built without
 * encrypt-then-MAC and extended master secret, so neither is offered.
 */
class CbcTransform implements Transform {
  private readonly macEnc: Buffer;
  private readonly macDec: Buffer;
  private readonly encKey: Buffer;
  private readonly decKey: Buffer;

  constructor(keyBlock: Buffer) {
    // Client MAC, server MAC, client key, server key.
    this.macEnc = keyBlock.subarray(0, CBC_MAC_LEN);
    this.macDec = keyBlock.subarray(CBC_MAC_LEN, CBC_MAC_LEN * 2);
    this.encKey = keyBlock.subarray(CBC_MAC_LEN * 2, CBC_MAC_LEN * 2 + CBC_KEY_LEN);
    this.decKey = keyBlock.subarray(CBC_MAC_LEN * 2 + CBC_KEY_LEN, CBC_MAC_LEN * 2 + CBC_KEY_LEN * 2);
  }

  private static mac(key: Buffer, epoch: number, seq: number, contentType: number, payload: Buffer): Buffer {
    const header = Buffer.alloc(13);
    header.writeUInt16BE(epoch, 0);
    header.writeUIntBE(seq, 2, 6);
    header[8] = contentType;
    header.writeUInt16BE(0xfefd, 9);
    header.writeUInt16BE(payload.length, 11);
    return createHmac('sha256', key).update(header).update(payload).digest();
  }

  protect(epoch: number, seq: number, contentType: number, payload: Buffer): Buffer {
    const content = Buffer.concat([payload, CbcTransform.mac(this.macEnc, epoch, seq, contentType, payload)]);
    const pad = (CBC_BLOCK - ((content.length + 1) % CBC_BLOCK)) % CBC_BLOCK;
    const block = Buffer.concat([content, Buffer.alloc(pad + 1, pad)]);
    const iv = randomBytes(CBC_BLOCK);
    const cipher = createCipheriv('aes-128-cbc', this.encKey, iv).setAutoPadding(false);
    return Buffer.concat([iv, cipher.update(block), cipher.final()]);
  }

  /**
   * The plaintext, or undefined when the record is not authentic. Padding
   * and MAC failures are folded into one flag so neither returns earlier.
   * Node gives no constant-time guarantee end to end; on a LAN with a
   * pre-shared key that is stated rather than engineered away.
   */
  unprotect(epoch: number, seq: number, contentType: number, fragment: Buffer): Buffer | undefined {
    if (fragment.length < CBC_BLOCK * 2 || (fragment.length - CBC_BLOCK) % CBC_BLOCK !== 0) return undefined;
    const decipher = createDecipheriv('aes-128-cbc', this.decKey, fragment.subarray(0, CBC_BLOCK)).setAutoPadding(false);
    const plain = Buffer.concat([decipher.update(fragment.subarray(CBC_BLOCK)), decipher.final()]);
    let pad = plain[plain.length - 1];
    let bad = 0;
    if (pad + 1 + CBC_MAC_LEN > plain.length) {
      bad = 1;
      pad = 0;
    }
    const scan = Math.min(plain.length, 256);
    for (let index = 0; index < scan; index += 1) {
      const within = index <= pad ? 1 : 0;
      bad |= (plain[plain.length - 1 - index] ^ pad) & -within;
    }
    const content = plain.subarray(0, plain.length - pad - 1);
    const payload = content.subarray(0, content.length - CBC_MAC_LEN);
    const mac = content.subarray(content.length - CBC_MAC_LEN);
    const expected = CbcTransform.mac(this.macDec, epoch, seq, contentType, payload);
    if (mac.length !== expected.length || !timingSafeEqual(mac, expected)) bad = 1;
    return bad ? undefined : Buffer.from(payload);
  }
}

/** A pre-shared key and the identity it is known by. */
export interface PskCredential {
  /** For an OwnerPSK, the 16 bytes of the owner UUID. */
  identity: Buffer;
  /** 16 or 32 bytes. */
  key: Buffer;
}

export interface DtlsClientOptions {
  /** The client certificate first, then any intermediates, DER-encoded. Not with `psk`. */
  chainDer?: Buffer[];
  /** The private key matching the client certificate. RSA or P-256. */
  privateKey?: KeyObject;
  /** Authenticate with a pre-shared key instead of a certificate. */
  psk?: PskCredential;
  /**
   * Which certificate ciphersuite to offer: AES-128-GCM (the default, what
   * appliances speak in normal operation) or AES-128-CCM with an 8-byte tag,
   * which OCF manufacturer-certificate ownership transfer runs over. Ignored
   * with `psk`.
   */
  certSuite?: 'gcm' | 'ccm8';
  /** Path MTU the handshake is fragmented to when no length is negotiated. */
  mtu?: number;
  /** Offer `max_fragment_length`. Leave unset for a plain handshake. */
  maxFragmentLength?: MaxFragmentLength;
  /**
   * Decides trust in the appliance's certificate chain (leaf first, DER) and
   * throws to refuse. Without it the session authenticates us to the
   * appliance but not the appliance to us, as upstream does by default.
   */
  verifyPeerChain?: (chainDer: Buffer[]) => void;
}

interface Reassembly {
  length: number;
  buffer: Buffer;
  seen: Uint8Array;
  remaining: number;
}

export class DtlsClient {
  private readonly chainDer: Buffer[];
  private readonly privateKey: KeyObject | undefined;
  private readonly psk: PskCredential | undefined;
  private readonly suite: number;
  private readonly mtu: number;
  private readonly mfl: MaxFragmentLength | undefined;
  private readonly verifyPeerChain: ((chainDer: Buffer[]) => void) | undefined;

  private state: State = 'start';
  private outbox: Buffer[] = [];
  private appData: Buffer[] = [];
  private transcript: Buffer[] = [];
  private sendEpoch = 0;
  private sendSeq = 0;
  private nextMsgSeq = 0;
  private recvWindow = new ReplayWindow();
  private transform: Transform | undefined;
  private readActive = false;

  private clientRandom: Buffer = Buffer.alloc(0);
  private serverRandom: Buffer = Buffer.alloc(0);
  private cookie: Buffer = Buffer.alloc(0);
  private masterSecret: Buffer = Buffer.alloc(0);
  private ecdhPublic: Buffer = Buffer.alloc(0);
  private premaster: Buffer = Buffer.alloc(0);

  private pending = new Map<number, Reassembly>();
  private ready = new Map<number, { type: number; body: Buffer }>();
  private nextRecvMsgSeq = 0;

  private flight: Buffer[] = [];
  private rtoMs = 1000;
  private helloVerifyCount = 0;
  private failure: string | undefined;
  private closedByPeer = false;

  private peerChain: Buffer[] = [];
  private peerPublicKey: KeyObject | undefined;
  private certificateRequested = false;
  private requestSigAlgs: Array<[number, number]> = [];
  private mflAgreed = false;

  constructor(options: DtlsClientOptions) {
    if (options.psk) {
      if (options.chainDer || options.privateKey) throw new RangeError('give a certificate or a psk, not both');
      const { identity, key } = options.psk;
      if (identity.length < 1 || identity.length > 0xffff) throw new RangeError('psk identity must be 1 to 65535 bytes');
      if (key.length !== 16 && key.length !== 32) throw new RangeError('psk key must be 16 or 32 bytes');
    } else {
      const chain = options.chainDer ?? [];
      if (chain.length === 0 || chain.length > MAX_CHAIN_CERTS) {
        throw new RangeError(`chainDer must hold 1 to ${MAX_CHAIN_CERTS} certificates`);
      }
      if (!options.privateKey) throw new RangeError('a certificate needs its privateKey');
    }
    const mtu = options.mtu ?? 1200;
    if (!Number.isInteger(mtu) || mtu < 256 || mtu > 65535) {
      throw new RangeError('mtu must be between 256 and 65535');
    }
    if (options.maxFragmentLength !== undefined && !(options.maxFragmentLength in MFL_CODES)) {
      throw new RangeError('maxFragmentLength must be 512, 1024, 2048 or 4096');
    }
    this.chainDer = options.chainDer ?? [];
    this.privateKey = options.privateKey;
    this.psk = options.psk;
    this.suite = options.psk
      ? SUITE_PSK
      : options.certSuite === 'ccm8'
        ? SUITE_CERTIFICATE_CCM8
        : SUITE_CERTIFICATE;
    this.mtu = mtu;
    this.mfl = options.maxFragmentLength;
    this.verifyPeerChain = options.verifyPeerChain;
  }

  // -- what the caller reads ---------------------------------------------

  get established(): boolean {
    return this.state === 'established';
  }

  /** Why the session failed, or undefined while it has not. */
  get failed(): string | undefined {
    return this.failure;
  }

  /** The appliance sent an authenticated close_notify. */
  get peerClosed(): boolean {
    return this.closedByPeer;
  }

  /** The appliance's certificate chain, leaf first, as DER. */
  get peerChainDer(): Buffer[] {
    return [...this.peerChain];
  }

  /** The fragment length the appliance echoed, or undefined if it did not. */
  get negotiatedFragmentLength(): number | undefined {
    return this.mflAgreed ? this.mfl : undefined;
  }

  /**
   * Derive a key from the established session the way OCF ownership transfer
   * does (see {@link ownerKeyFromSession}), to agree an OwnerPSK without ever
   * sending it: `label` is the method string (e.g. `oic.sec.doxm.mfgcert`)
   * and `seed` is the owner UUID followed by the device UUID, 16 raw bytes
   * each. Both ends compute the same bytes.
   */
  exportKey(label: string, seed: Buffer, length: number): Buffer {
    if (this.state !== 'established') throw new DtlsError('session is not established');
    return ownerKeyFromSession(
      {
        masterSecret: this.masterSecret,
        clientRandom: this.clientRandom,
        serverRandom: this.serverRandom,
        keyBlockLength: ownerKeyBlockLength(this.suite),
      },
      label,
      seed,
      length,
    );
  }

  /** Records waiting to be sent, each one its own datagram. */
  takeOutbound(): Buffer[] {
    const out = this.outbox;
    this.outbox = [];
    return out;
  }

  /** Decrypted application records received since the last call. */
  takeAppData(): Buffer[] {
    const out = this.appData;
    this.appData = [];
    return out;
  }

  /** Milliseconds to wait before retransmitting, or undefined when idle. */
  get retransmitDelayMs(): number | undefined {
    return this.flight.length > 0 && !this.failure ? this.rtoMs : undefined;
  }

  /** Requeue the last flight and back off (RFC 6347 4.2.4). */
  retransmit(): void {
    if (this.flight.length === 0 || this.failure) return;
    this.outbox.push(...this.flight);
    this.rtoMs = Math.min(this.rtoMs * 2, 60000);
  }

  // -- driving ------------------------------------------------------------

  /** Begin the handshake by queueing the first ClientHello. */
  start(): void {
    if (this.state !== 'start') return;
    this.sendClientHello(Buffer.alloc(0));
    this.state = 'sent_hello';
  }

  /** Hand one inbound UDP datagram to the engine. */
  receive(datagram: Buffer): void {
    if (this.failure) return;
    for (const record of splitRecords(datagram)) {
      this.handleRecord(record);
      if (this.failure) return;
    }
  }

  /** Encrypt and queue one application record. */
  send(data: Buffer): void {
    if (this.failure) throw new DtlsError(this.failure);
    if (this.state !== 'established') throw new DtlsError('session is not established');
    const limit = this.negotiatedFragmentLength;
    if (limit !== undefined && data.length > limit) {
      // One CoAP message is one record, so splitting would hand the
      // appliance two half-messages. The caller sizes messages to the limit.
      throw new DtlsError(
        `application record of ${data.length} bytes exceeds the negotiated fragment length of ${limit}`,
      );
    }
    this.emitRecord(CT_APPLICATION_DATA, data);
  }

  /** Queue a close_notify. */
  /**
   * Give up a handshake that is still running, and tell the appliance: the
   * fatal alert makes the firmware drop its half, which it otherwise keeps
   * for minutes. The alert is in the outbox afterwards.
   */
  abort(reason: string): void {
    if (this.state === 'established' || this.failure !== undefined) return;
    this.flight = [];
    try {
      this.emitRecord(CT_ALERT, Buffer.from([ALERT_FATAL, ALERT_HANDSHAKE_FAILURE]));
    } catch {
      // The failure below is the one that matters.
    }
    this.fail(reason);
  }

  shutdown(): void {
    if (this.state === 'established' && !this.failure) {
      this.emitRecord(CT_ALERT, Buffer.from([ALERT_WARNING, ALERT_CLOSE_NOTIFY]));
    }
  }

  // -- outbound -------------------------------------------------------------

  private sendClientHello(cookie: Buffer): void {
    if (cookie.length === 0) this.clientRandom = randomBytes(32);
    const groups = Buffer.from([0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, NAMED_CURVE_SECP256R1]);
    const pointFormats = Buffer.from([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    const offer = Buffer.from(SIGNATURE_OFFER.flat());
    const sigAlgs = Buffer.concat([
      Buffer.from([0x00, 0x0d]),
      uint16(offer.length + 2),
      uint16(offer.length),
      offer,
    ]);
    // A PSK key exchange carries no signature, so no algorithms are offered.
    const extensions = this.psk ? [groups, pointFormats] : [groups, pointFormats, sigAlgs];
    if (this.mfl !== undefined) {
      extensions.push(Buffer.from([0x00, 0x01, 0x00, 0x01, MFL_CODES[this.mfl]]));
    }
    const extensionBlock = Buffer.concat(extensions);
    const body = Buffer.concat([
      VERSION,
      this.clientRandom,
      Buffer.from([0]), // session_id
      Buffer.from([cookie.length]),
      cookie,
      uint16(2),
      uint16(this.suite),
      Buffer.from([1, 0]), // null compression
      uint16(extensionBlock.length),
      extensionBlock,
    ]);
    this.startFlight();
    this.emitHandshake(HT_CLIENT_HELLO, body);
  }

  private startFlight(): void {
    this.flight = [];
    this.rtoMs = 1000;
  }

  /** Largest handshake-message body one record may carry. */
  private fragmentLimit(): number {
    // A negotiated fragment length binds both directions, so our own
    // Certificate has to fit it. Otherwise the MTU stands in, less the IP,
    // UDP, record and handshake headers.
    const budget = this.mflAgreed && this.mfl !== undefined ? this.mfl : this.mtu - 28 - 13;
    return Math.max(64, budget - HANDSHAKE_HEADER);
  }

  /**
   * Emit one handshake message, fragmented to fit. The transcript always
   * carries the unfragmented message (RFC 6347 4.2.6), and message_seq
   * advances once per message, not per fragment.
   */
  private emitHandshake(type: number, body: Buffer): void {
    const limit = this.fragmentLimit();
    const msgSeq = this.nextMsgSeq++;
    const total = body.length;
    this.transcript.push(handshakeHeader(type, total, msgSeq, 0, total), body);
    let offset = 0;
    do {
      const chunk = body.subarray(offset, offset + limit);
      this.emitRecord(
        CT_HANDSHAKE,
        Buffer.concat([handshakeHeader(type, total, msgSeq, offset, chunk.length), chunk]),
      );
      offset += chunk.length;
    } while (offset < total);
  }

  private emitRecord(contentType: number, payload: Buffer): void {
    if (this.sendSeq > MAX_SEQ) {
      this.fail('DTLS sequence number space exhausted');
      throw new DtlsError(this.failure ?? 'failed');
    }
    const epoch = this.sendEpoch;
    const seq = this.sendSeq++;
    const fragment =
      this.transform && epoch > 0 ? this.transform.protect(epoch, seq, contentType, payload) : payload;
    const header = Buffer.alloc(RECORD_HEADER);
    header[0] = contentType;
    VERSION.copy(header, 1);
    header.writeUInt16BE(epoch, 3);
    header.writeUIntBE(seq, 5, 6);
    header.writeUInt16BE(fragment.length, 11);
    const record = Buffer.concat([header, fragment]);
    this.outbox.push(record);
    // Only handshake flights are retransmitted; application records are the
    // caller's to retry.
    if (contentType === CT_HANDSHAKE || contentType === CT_CHANGE_CIPHER_SPEC) {
      this.flight.push(record);
    }
  }

  // -- inbound ----------------------------------------------------------------

  private handleRecord(record: Buffer): void {
    const contentType = record[0];
    const version = record.subarray(1, 3);
    const epoch = record.readUInt16BE(3);
    const seq = record.readUIntBE(5, 6);
    const fragment = record.subarray(RECORD_HEADER);
    let helloVerifyOnly = false;
    if (!version.equals(VERSION)) {
      // OpenSSL frames its HelloVerifyRequest as DTLS 1.0. That one message
      // is admitted in that framing and nothing else is.
      const admitted =
        version.equals(VERSION_1_0) &&
        epoch === 0 &&
        contentType === CT_HANDSHAKE &&
        (this.state === 'sent_hello' || this.state === 'sent_cookie_hello') &&
        fragment[0] === HT_HELLO_VERIFY_REQUEST;
      if (!admitted) return;
      helloVerifyOnly = true;
    }

    // A retransmitted earlier-epoch record, or one we cannot read yet.
    if (epoch !== (this.readActive ? 1 : 0)) return;

    let payload: Buffer;
    if (epoch > 0) {
      if (!this.transform) return;
      if (this.recvWindow.isReplay(seq)) return;
      const plain = this.transform.unprotect(epoch, seq, contentType, fragment);
      if (plain === undefined) return;
      this.recvWindow.accept(seq);
      payload = plain;
    } else {
      // Epoch 0 carries no MAC. Handshake de-duplication is done on
      // message_seq, which the state machine guards.
      payload = fragment;
    }

    if (contentType === CT_HANDSHAKE) {
      this.handleHandshakeFragment(payload, epoch > 0, helloVerifyOnly);
    } else if (contentType === CT_CHANGE_CIPHER_SPEC) {
      if (payload.length === 1 && payload[0] === 1 && this.state === 'sent_client_flight') {
        this.readActive = true;
        this.recvWindow = new ReplayWindow();
      }
    } else if (contentType === CT_ALERT) {
      this.handleAlert(payload, epoch > 0);
    } else if (contentType === CT_APPLICATION_DATA) {
      // Epoch-0 application data was never authenticated.
      if (epoch === 0 || payload.length === 0) return;
      if (this.appData.length >= MAX_APPDATA) this.appData.shift();
      this.appData.push(payload);
    }
  }

  private handleAlert(payload: Buffer, authenticated: boolean): void {
    if (payload.length < 2) return;
    const [level, description] = payload;
    if (description === ALERT_CLOSE_NOTIFY) {
      // A spoofed plaintext close_notify must not end a live session.
      if (authenticated) this.closedByPeer = true;
      return;
    }
    // Fatal alerts are honoured during the handshake even unauthenticated:
    // it is the only way to learn of a handshake_failure before the timeout.
    if (level === ALERT_FATAL) this.fail(`peer sent fatal alert ${description}`);
  }

  private handleHandshakeFragment(
    payload: Buffer,
    authenticated: boolean,
    helloVerifyOnly: boolean,
  ): void {
    // Renegotiation is disabled on the appliance and unsupported here.
    if (this.state === 'established' && authenticated) return;
    let offset = 0;
    while (offset + HANDSHAKE_HEADER <= payload.length) {
      const type = payload[offset];
      if (helloVerifyOnly && type !== HT_HELLO_VERIFY_REQUEST) return;
      const length = payload.readUIntBE(offset + 1, 3);
      const msgSeq = payload.readUInt16BE(offset + 4);
      const fragOffset = payload.readUIntBE(offset + 6, 3);
      const fragLength = payload.readUIntBE(offset + 9, 3);
      const bodyStart = offset + HANDSHAKE_HEADER;
      if (bodyStart + fragLength > payload.length || fragOffset + fragLength > length) return;
      if (length > MAX_HANDSHAKE_MESSAGE) {
        this.abandon('handshake message too large');
        return;
      }
      const body = payload.subarray(bodyStart, bodyStart + fragLength);
      offset = bodyStart + fragLength;

      // HelloVerifyRequest is answered at once and never reassembled.
      if (type === HT_HELLO_VERIFY_REQUEST && fragOffset === 0) {
        this.handleHelloVerifyRequest(body, msgSeq);
        continue;
      }
      if (msgSeq < this.nextRecvMsgSeq) continue; // a server retransmit
      const complete = this.reassemble(msgSeq, length, fragOffset, body);
      if (complete !== undefined) {
        if (this.ready.size >= MAX_PENDING_MESSAGES) {
          this.abandon('too many out-of-order handshake messages');
          return;
        }
        this.ready.set(msgSeq, { type, body: complete });
        this.deliverReady();
      }
      if (this.failure) return;
    }
  }

  private reassemble(
    msgSeq: number,
    length: number,
    fragOffset: number,
    body: Buffer,
  ): Buffer | undefined {
    if (fragOffset === 0 && body.length === length) return Buffer.from(body);
    let entry = this.pending.get(msgSeq);
    if (!entry || entry.length !== length) {
      if (!entry && this.pending.size >= MAX_PENDING_MESSAGES) {
        this.abandon('too many incomplete handshake messages');
        return undefined;
      }
      entry = { length, buffer: Buffer.alloc(length), seen: new Uint8Array(length), remaining: length };
      this.pending.set(msgSeq, entry);
    }
    body.copy(entry.buffer, fragOffset);
    for (let i = fragOffset; i < fragOffset + body.length; i += 1) {
      if (!entry.seen[i]) {
        entry.seen[i] = 1;
        entry.remaining -= 1;
      }
    }
    if (entry.remaining > 0) return undefined;
    this.pending.delete(msgSeq);
    return entry.buffer;
  }

  /** Deliver complete messages strictly in message_seq order. */
  private deliverReady(): void {
    for (;;) {
      const entry = this.ready.get(this.nextRecvMsgSeq);
      if (!entry) return;
      const msgSeq = this.nextRecvMsgSeq;
      this.ready.delete(msgSeq);
      this.nextRecvMsgSeq = msgSeq + 1;
      this.deliverHandshake(entry.type, msgSeq, entry.body);
      if (this.failure) return;
    }
  }

  private deliverHandshake(type: number, msgSeq: number, body: Buffer): void {
    const record = () =>
      this.transcript.push(handshakeHeader(type, body.length, msgSeq, 0, body.length), body);
    switch (type) {
      case HT_SERVER_HELLO:
        record();
        this.handleServerHello(body);
        break;
      case HT_CERTIFICATE:
        record();
        this.handleCertificate(body);
        break;
      case HT_SERVER_KEY_EXCHANGE:
        record();
        this.handleServerKeyExchange(body);
        break;
      case HT_CERTIFICATE_REQUEST:
        record();
        this.handleCertificateRequest(body);
        break;
      case HT_SERVER_HELLO_DONE:
        record();
        if (this.state === 'got_server_params') {
          this.state = 'sent_client_flight';
          this.sendClientFlight();
        }
        break;
      case HT_FINISHED:
        this.handleServerFinished(body);
        break;
      default:
        break;
    }
  }

  /**
   * Answer a HelloVerifyRequest, including a repeated one. Answering only
   * the first leaves both sides retransmitting until the deadline, so each
   * is answered, up to a bound.
   */
  private handleHelloVerifyRequest(body: Buffer, msgSeq: number): void {
    if (this.state !== 'sent_hello' && this.state !== 'sent_cookie_hello') return;
    if (body.length < 3) return;
    const cookieLength = body[2];
    if (3 + cookieLength > body.length) return;
    const cookie = Buffer.from(body.subarray(3, 3 + cookieLength));
    if (this.state === 'sent_cookie_hello') {
      this.helloVerifyCount += 1;
      if (this.helloVerifyCount > MAX_HELLO_VERIFY) {
        this.abandon('server kept re-issuing HelloVerifyRequest');
        return;
      }
      // An identical cookie means our answer was lost or the server
      // re-challenged inside one clock second. The flight timer owns that.
      if (cookie.equals(this.cookie)) return;
    }
    this.cookie = cookie;
    // RFC 6347 4.2.1: the transcript starts at the ClientHello that carries
    // the accepted cookie.
    this.transcript = [];
    // The server mirrors our message_seq, so its next message follows the
    // HelloVerifyRequest just read.
    this.nextRecvMsgSeq = msgSeq + 1;
    this.ready.clear();
    this.sendClientHello(cookie);
    this.state = 'sent_cookie_hello';
  }

  private handleServerHello(body: Buffer): void {
    if (this.state !== 'sent_hello' && this.state !== 'sent_cookie_hello') return;
    if (body.length < 35) return this.abandon('short ServerHello');
    if (!body.subarray(0, 2).equals(VERSION)) {
      return this.abandon('server selected a version other than DTLS 1.2');
    }
    this.serverRandom = Buffer.from(body.subarray(2, 34));
    let offset = 34;
    offset += 1 + body[offset];
    if (offset + 3 > body.length) return this.abandon('malformed ServerHello');
    const suite = body.readUInt16BE(offset);
    if (suite !== this.suite) {
      return this.abandon(`server selected unexpected ciphersuite 0x${suite.toString(16)}`);
    }
    if (body[offset + 2] !== 0) return this.abandon('server selected a compression method');

    const echoed = parseHelloExtensions(body, offset + 3);
    if (!echoed) return this.abandon('malformed ServerHello extensions');
    const mflEcho = echoed.get(0x0001);
    if (mflEcho) {
      if (this.mfl === undefined) {
        return this.abandon('server echoed a fragment length that was not offered');
      }
      if (mflEcho.length !== 1 || mflEcho[0] !== MFL_CODES[this.mfl]) {
        return this.abandon('server echoed a different fragment length');
      }
      this.mflAgreed = true;
    }
    this.state = 'got_server_hello';
  }

  private handleCertificate(body: Buffer): void {
    if (this.state !== 'got_server_hello') return;
    if (this.psk) return this.abandon('server sent a certificate in a PSK handshake');
    if (this.peerChain.length > 0) return this.abandon('server sent more than one Certificate');
    const chain = parseCertificateList(body);
    if (!chain) return this.abandon('malformed Certificate message');
    if (chain.length === 0) return this.abandon('server sent an empty certificate chain');
    try {
      // OpenSSL parses the appliance's factory leaf where stricter parsers
      // refuse it. Nothing here is a trust decision: the key only checks
      // the ServerKeyExchange signature.
      this.peerPublicKey = new X509Certificate(chain[0]).publicKey;
    } catch {
      return this.abandon('server leaf certificate did not parse');
    }
    this.peerChain = chain;
  }

  /**
   * Read and verify the signed ECDHE parameters. The signature is what ties
   * the ephemeral key share to the certificate the peer just presented.
   */
  private handleServerKeyExchange(body: Buffer): void {
    if (this.state !== 'got_server_hello') return;
    if (this.psk) return this.handlePskServerKeyExchange(body);
    if (!this.peerPublicKey) return this.abandon('ServerKeyExchange arrived before the certificate');
    if (body.length < 4) return this.abandon('short ServerKeyExchange');
    if (body[0] !== ECCURVETYPE_NAMED) return this.abandon('server offered a non-named curve');
    const curve = body.readUInt16BE(1);
    if (curve !== NAMED_CURVE_SECP256R1) {
      return this.abandon(`server offered unexpected curve 0x${curve.toString(16)}`);
    }
    const pointLength = body[3];
    const point = body.subarray(4, 4 + pointLength);
    if (point.length !== pointLength || pointLength === 0) {
      return this.abandon('malformed server ECDH point');
    }
    const params = body.subarray(0, 4 + pointLength);
    const rest = body.subarray(4 + pointLength);
    if (rest.length < 4) return this.abandon('ServerKeyExchange carries no signature');
    const hashId = rest[0];
    const sigId = rest[1];
    const sigLength = rest.readUInt16BE(2);
    const signature = rest.subarray(4, 4 + sigLength);
    if (signature.length !== sigLength || sigLength === 0) {
      return this.abandon('malformed ServerKeyExchange signature');
    }
    if (!SIGNATURE_OFFER.some(([h, s]) => h === hashId && s === sigId)) {
      return this.abandon(`server signed with an algorithm that was not offered (${hashId},${sigId})`);
    }
    const signed = Buffer.concat([this.clientRandom, this.serverRandom, params]);
    if (!verifySignature(this.peerPublicKey, hashId, sigId, signature, signed)) {
      return this.abandon('ServerKeyExchange signature did not verify');
    }
    if (!this.agree(point)) return;
    this.premaster = this.sharedSecret;
    this.state = 'got_server_params';
  }

  private sharedSecret: Buffer = Buffer.alloc(0);

  /** Generate our key share and the shared secret with the server's point. */
  private agree(point: Buffer): boolean {
    const ecdh = createECDH('prime256v1');
    this.ecdhPublic = ecdh.generateKeys();
    try {
      // Refuses a point that is malformed or not on the curve.
      this.sharedSecret = ecdh.computeSecret(point);
      return true;
    } catch {
      this.abandon('server ECDH point is not on secp256r1');
      return false;
    }
  }

  /**
   * An ECDHE-PSK ServerKeyExchange: the identity hint, then the curve and
   * point, and no signature (RFC 5489). The premaster is the ECDH secret
   * and the key, each with a length prefix.
   */
  private handlePskServerKeyExchange(body: Buffer): void {
    const psk = this.psk as PskCredential;
    if (body.length < 2) return this.abandon('short ServerKeyExchange');
    const offset = 2 + body.readUInt16BE(0);
    if (offset + 4 > body.length) return this.abandon('malformed ServerKeyExchange');
    if (body[offset] !== ECCURVETYPE_NAMED) return this.abandon('server offered a non-named curve');
    const curve = body.readUInt16BE(offset + 1);
    if (curve !== NAMED_CURVE_SECP256R1) {
      return this.abandon(`server offered unexpected curve 0x${curve.toString(16)}`);
    }
    const pointLength = body[offset + 3];
    const point = body.subarray(offset + 4, offset + 4 + pointLength);
    if (point.length !== pointLength || pointLength === 0) return this.abandon('malformed server ECDH point');
    if (!this.agree(point)) return;
    const shared = this.sharedSecret;
    this.premaster = Buffer.concat([uint16(shared.length), shared, uint16(psk.key.length), psk.key]);
    this.state = 'got_server_params';
  }

  private handleCertificateRequest(body: Buffer): void {
    if (this.state !== 'got_server_hello' && this.state !== 'got_server_params') return;
    const algorithms = parseCertificateRequest(body);
    if (!algorithms) return this.abandon('malformed CertificateRequest');
    this.certificateRequested = true;
    this.requestSigAlgs = algorithms;
  }

  /** Certificate, ClientKeyExchange, CertificateVerify, CCS, Finished. */
  private sendClientFlight(): void {
    if (this.psk) return this.sendPskClientFlight(this.psk);
    if (this.verifyPeerChain) {
      if (this.peerChain.length === 0) return this.abandon('peer presented no certificate to verify');
      try {
        this.verifyPeerChain([...this.peerChain]);
      } catch (error) {
        return this.abandon(`peer certificate rejected: ${(error as Error).name}`);
      }
    }
    let signatureAlgorithm: readonly [number, number] | undefined;
    if (this.certificateRequested) {
      signatureAlgorithm = this.clientSignatureAlgorithm();
      if (!signatureAlgorithm) {
        return this.abandon('no offered signature algorithm matches our key');
      }
    }

    this.startFlight();
    // Certificate and CertificateVerify go out only when the server asked.
    if (this.certificateRequested) {
      this.emitHandshake(HT_CERTIFICATE, encodeCertificateList(this.chainDer));
    }
    this.emitHandshake(
      HT_CLIENT_KEY_EXCHANGE,
      Buffer.concat([Buffer.from([this.ecdhPublic.length]), this.ecdhPublic]),
    );
    if (signatureAlgorithm) {
      // CertificateVerify signs every handshake message so far, this one
      // excluded.
      const [hashId, sigId] = signatureAlgorithm;
      const signature = cryptoSign(HASHES[hashId], Buffer.concat(this.transcript), this.privateKey as KeyObject);
      this.emitHandshake(
        HT_CERTIFICATE_VERIFY,
        Buffer.concat([Buffer.from([hashId, sigId]), uint16(signature.length), signature]),
      );
    }

    // Both certificate suites use the same 40-byte key block (no MAC keys);
    // only the record AEAD differs.
    const transform =
      this.suite === SUITE_CERTIFICATE_CCM8
        ? (keyBlock: Buffer) => new Ccm8Transform(keyBlock)
        : (keyBlock: Buffer) => new GcmTransform(keyBlock);
    this.finishFlight(GCM_KEY_LEN * 2 + GCM_SALT_LEN * 2, transform);
  }

  /** ClientKeyExchange (identity, then our point), CCS, Finished. */
  private sendPskClientFlight(psk: PskCredential): void {
    this.startFlight();
    this.emitHandshake(
      HT_CLIENT_KEY_EXCHANGE,
      Buffer.concat([uint16(psk.identity.length), psk.identity, Buffer.from([this.ecdhPublic.length]), this.ecdhPublic]),
    );
    this.finishFlight(CBC_MAC_LEN * 2 + CBC_KEY_LEN * 2, (keyBlock) => new CbcTransform(keyBlock));
  }

  /** Derive the keys, then send ChangeCipherSpec and Finished. */
  private finishFlight(keyBlockLength: number, transform: (keyBlock: Buffer) => Transform): void {
    const randoms = Buffer.concat([this.clientRandom, this.serverRandom]);
    this.masterSecret = prf(this.premaster, 'master secret', randoms, 48);
    const keyBlock = prf(
      this.masterSecret,
      'key expansion',
      Buffer.concat([this.serverRandom, this.clientRandom]),
      keyBlockLength,
    );

    this.emitRecord(CT_CHANGE_CIPHER_SPEC, Buffer.from([1]));
    this.transform = transform(keyBlock);
    this.sendEpoch = 1;
    this.sendSeq = 0;
    this.emitHandshake(HT_FINISHED, this.finishedData('client finished'));
  }

  private finishedData(label: string): Buffer {
    const digest = createHash('sha256').update(Buffer.concat(this.transcript)).digest();
    return prf(this.masterSecret, label, digest, VERIFY_DATA_LEN);
  }

  /** A signature algorithm both sides accept for our key. */
  private clientSignatureAlgorithm(): readonly [number, number] | undefined {
    const kind = this.privateKey?.asymmetricKeyType === 'ec' ? SIG_ECDSA : SIG_RSA;
    // An absent or empty list means the server stated no preference.
    const allowed = this.requestSigAlgs.length > 0 ? this.requestSigAlgs : SIGNATURE_OFFER;
    return SIGNATURE_OFFER.find(
      ([hash, sig]) => sig === kind && allowed.some(([h, s]) => h === hash && s === sig),
    );
  }

  private handleServerFinished(body: Buffer): void {
    if (!this.readActive || this.state !== 'sent_client_flight') return;
    const expected = this.finishedData('server finished');
    if (body.length !== VERIFY_DATA_LEN || !timingSafeEqual(body, expected)) {
      return this.fail('server Finished did not verify');
    }
    this.state = 'established';
    this.flight = [];
  }

  private fail(reason: string): void {
    if (this.failure === undefined) this.failure = reason;
  }

  /**
   * Fail a handshake that we stop, and tell the appliance. An epoch-zero
   * fatal handshake_failure makes the firmware drop its half of the
   * handshake; without it a retry from the same port failed for minutes.
   */
  private abandon(reason: string): void {
    if (this.failure === undefined && this.sendEpoch === 0) {
      this.flight = [];
      try {
        this.emitRecord(CT_ALERT, Buffer.from([ALERT_FATAL, ALERT_HANDSHAKE_FAILURE]));
      } catch {
        // The failure below is the one that matters.
      }
    }
    this.fail(reason);
  }
}

// -- encoding and parsing helpers ---------------------------------------------

function encodeCertificateList(chain: Buffer[]): Buffer {
  const body = Buffer.concat(chain.flatMap((entry) => [uint24(entry.length), entry]));
  return Buffer.concat([uint24(body.length), body]);
}

function parseCertificateList(body: Buffer): Buffer[] | undefined {
  if (body.length < 3) return undefined;
  const total = body.readUIntBE(0, 3);
  if (total !== body.length - 3) return undefined;
  const out: Buffer[] = [];
  let offset = 3;
  while (offset < body.length) {
    if (offset + 3 > body.length) return undefined;
    const size = body.readUIntBE(offset, 3);
    offset += 3;
    if (size === 0 || offset + size > body.length) return undefined;
    out.push(Buffer.from(body.subarray(offset, offset + size)));
    offset += size;
    if (out.length > MAX_CHAIN_CERTS) return undefined;
  }
  return out;
}

/** The signature algorithms the server will accept from us. */
function parseCertificateRequest(body: Buffer): Array<[number, number]> | undefined {
  if (body.length < 1) return undefined;
  let offset = 1 + body[0];
  if (offset + 2 > body.length) return undefined;
  const sigLength = body.readUInt16BE(offset);
  offset += 2;
  if (sigLength % 2 !== 0 || offset + sigLength > body.length) return undefined;
  const algorithms: Array<[number, number]> = [];
  for (let i = 0; i < sigLength; i += 2) algorithms.push([body[offset + i], body[offset + i + 1]]);
  offset += sigLength;
  if (offset + 2 > body.length) return undefined;
  if (offset + 2 + body.readUInt16BE(offset) > body.length) return undefined;
  return algorithms;
}

function parseHelloExtensions(body: Buffer, start: number): Map<number, Buffer> | undefined {
  const out = new Map<number, Buffer>();
  if (start === body.length) return out;
  if (start + 2 > body.length) return undefined;
  let offset = start + 2;
  const end = offset + body.readUInt16BE(start);
  // The block ends the message; trailing bytes mean nobody wrote this hello.
  if (end !== body.length) return undefined;
  while (offset + 4 <= end) {
    const kind = body.readUInt16BE(offset);
    const size = body.readUInt16BE(offset + 2);
    offset += 4;
    if (offset + size > end) return undefined;
    out.set(kind, body.subarray(offset, offset + size));
    offset += size;
  }
  return offset === end ? out : undefined;
}

function verifySignature(
  publicKey: KeyObject,
  hashId: number,
  sigId: number,
  signature: Buffer,
  signed: Buffer,
): boolean {
  const algorithm = HASHES[hashId];
  if (!algorithm) return false;
  const expectedType = sigId === SIG_ECDSA ? 'ec' : sigId === SIG_RSA ? 'rsa' : undefined;
  if (!expectedType || publicKey.asymmetricKeyType !== expectedType) return false;
  try {
    return cryptoVerify(algorithm, signed, publicKey, signature);
  } catch {
    return false;
  }
}
