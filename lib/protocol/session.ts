/**
 * CoAP client session for a Samsung appliance, on top of a datagram channel.
 *
 * Ported from `DtlsCoapSession` in smartthings-local (MIT). The rules that
 * look unusual were measured on appliances there:
 *
 * - Responses are correlated by token and message ID, never arrival order:
 *   larger reads come back as an empty ACK followed by a separate CON.
 * - A multi-block read keeps one token across every block. A fresh token on
 *   a later block is dropped in silence.
 * - Requests are paced. Appliances drop requests sent faster than their
 *   firmware ceiling, so five a second is the default.
 * - A notification carrying only the first block of a large representation
 *   is withheld, and the resource is re-read from block 0 on a new token.
 * - Some generations push changes without the Observe option. A token is
 *   trusted as such a relation only after a second packet with a new
 *   message ID.
 */
import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';

import { DatagramChannel, DtlsChannel, DtlsChannelOptions } from './channel';
import {
  BLOCK_SZX,
  Block2Accumulator,
  CF_CBOR,
  CODE_CONTENT,
  CoapMessage,
  CoapOption,
  METHOD_GET,
  METHOD_POST,
  OBSERVE_DEREGISTER,
  OBSERVE_REGISTER,
  OPT_ACCEPT,
  OPT_BLOCK1,
  OPT_BLOCK2,
  OPT_CONTENT_FORMAT,
  OPT_ETAG,
  OPT_OBSERVE,
  OPT_SIZE1,
  OPT_SIZE2,
  RequestTarget,
  TYPE_CON,
  TYPE_NON,
  blockFields,
  blockValue,
  buildGet,
  classify,
  encodeMessage,
  formatCode,
  isSuccess,
  optionValues,
  targetOptions,
} from './coap';
import {
  BlockwiseError,
  FragmentLimitTimeoutError,
  MalformedMessageError,
  SessionClosedError,
  SessionResetError,
  SessionTimeoutError,
} from './errors';

const BLOCK_MAX_ATTEMPTS = 3;
const BLOCK_ACK_TIMEOUT_MS = 4000;
/** First wait before a retransmitted write is resent; it doubles each time (RFC 7252 4.2). */
const POST_RETRANSMIT_MS = 2000;
const PRIMER_SETTLE_MS = 300;
const REFETCH_TIMEOUT_MS = 15000;
const MAX_PENDING_REFETCH = 16;
const MAX_OBSERVE_RELATIONS = 0xff;
const REQUEST_TOKEN_BYTES = 4;
const OBSERVE_TOKEN_BYTES = 8;

// RFC 7641 3.4: the 24-bit Observe value compares as a serial number, and
// after 128 s without one, receipt time re-establishes the order.
const OBSERVE_SEQUENCE_MODULUS = 1 << 24;
const OBSERVE_SEQUENCE_HALF_RANGE = 1 << 23;
const OBSERVE_SEQUENCE_RESET_MS = 128000;

export interface CoapResponse {
  code: number;
  payload: Buffer;
}

export interface ObserveDelivery {
  href: string;
  payload: Buffer;
  query: readonly string[];
  /** This delivery answers the registration, not a later change. */
  registration: boolean;
  /** The Observe option value, or undefined on a push without the option. */
  sequence: number | undefined;
  /** The relation pushes without the Observe option. */
  legacy: boolean;
}

export interface SessionOptions {
  /** Maximum confirmable requests per second. */
  rateLimitRps?: number;
}

interface Observation {
  token: Buffer;
  href: string;
  query: readonly string[];
  sequence?: { value: number; receivedAt: number };
  plainMid?: number;
  legacy: boolean;
  legacyMid?: number;
}

class EtagChanged extends Error {}

/** One request waiting for its response. */
class Exchange {
  /** Responses not yet consumed. A queue, so a late duplicate arriving
   * right behind the awaited response cannot overwrite it. */
  readonly messages: CoapMessage[] = [];
  error: Error | undefined;
  acknowledged = false;
  private wake: (() => void) | undefined;

  constructor(
    readonly token: Buffer,
    readonly mid: number,
  ) {}

  signal(): void {
    const wake = this.wake;
    this.wake = undefined;
    wake?.();
  }

  /** Resolves true when something moved, false when `ms` passed first. */
  wait(ms: number): Promise<boolean> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.wake = undefined;
        resolve(false);
      }, ms);
      this.wake = () => {
        clearTimeout(timer);
        resolve(true);
      };
    });
  }
}

export function hrefOf(path: readonly string[]): string {
  return `/${path.join('/')}`;
}

export function pathOf(href: string): string[] {
  return href.split('/').filter((segment) => segment.length > 0);
}

function requestSize(options: CoapOption[], payload: Buffer): number {
  return encodeMessage({
    type: TYPE_CON,
    code: METHOD_POST,
    mid: 0,
    token: Buffer.alloc(REQUEST_TOKEN_BYTES),
    options,
    payload,
  }).length;
}

/**
 * The Block2 SZX a read must be primed to under `limit`, or undefined when
 * no primer is needed. The firmware answers block 0 at 1024 bytes unless
 * primed, and a response over the fragment length ends the session.
 */
export function block2Szx(limit: number | undefined): number | undefined {
  if (limit === undefined) return undefined;
  // A response's options at their longest: ETag, Content-Format, Block2, Size2.
  const options: CoapOption[] = [
    { number: OPT_ETAG, value: Buffer.alloc(8) },
    { number: OPT_CONTENT_FORMAT, value: Buffer.alloc(2) },
    { number: OPT_BLOCK2, value: Buffer.alloc(3) },
    { number: OPT_SIZE2, value: Buffer.alloc(4) },
  ];
  for (let szx = BLOCK_SZX; szx >= 0; szx -= 1) {
    if (requestSize(options, Buffer.alloc(1 << (szx + 4))) <= limit) {
      return szx === BLOCK_SZX ? undefined : szx;
    }
  }
  throw new RangeError(`no Block2 size fits the negotiated fragment length of ${limit}`);
}

/** A non-negative integer as a minimal big-endian CoAP uint option value. */
function uintToOption(value: number): Buffer {
  const bytes: number[] = [];
  for (let rest = value; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest & 0xff);
  return Buffer.from(bytes);
}

/**
 * The Block1 SZX a write must use so each request fits the negotiated
 * fragment length: 1024-byte blocks unless a smaller one is needed. The
 * probe allows for the largest Block1 and Size1 options the request carries.
 */
export function block1Szx(options: readonly CoapOption[], limit: number | undefined): number {
  if (limit === undefined) return BLOCK_SZX;
  for (let szx = BLOCK_SZX; szx >= 0; szx -= 1) {
    const probe: CoapOption[] = [
      ...options,
      { number: OPT_BLOCK1, value: blockValue(0, true, szx) },
      { number: OPT_SIZE1, value: uintToOption(0xffffff) },
    ];
    if (requestSize(probe, Buffer.alloc(1 << (szx + 4))) <= limit) return szx;
  }
  throw new RangeError(`no Block1 size fits the negotiated fragment length of ${limit}`);
}

function blockNumMatches(message: CoapMessage, num: number, szx: number): boolean {
  if (!isSuccess(message.code)) return true;
  const block2 = optionValues(message.options, OPT_BLOCK2);
  if (block2.length === 0) return num === 0;
  const fields = blockFields(block2[0]);
  return fields.num * (1 << (fields.szx + 4)) === num * (1 << (szx + 4));
}

export interface DtlsCoapSession {
  on(event: 'notification', listener: (delivery: ObserveDelivery) => void): this;
  /** A relation ended with a non-2.05 response. */
  on(event: 'observeError', listener: (href: string, code: number) => void): this;
  /** The session ended. `error` is set when it was not closed by us. */
  on(event: 'close', listener: (error?: Error) => void): this;
}

export class DtlsCoapSession extends EventEmitter {
  private closed = false;
  private mid = randomBytes(2).readUInt16BE();
  private tokenCounter = randomBytes(4).readUInt32BE();
  private readonly byToken = new Map<string, Exchange>();
  private readonly byMid = new Map<number, Exchange>();
  private readonly observations = new Map<string, Observation>();
  private readonly refetchPending = new Map<string, { observation: Observation; registration: boolean }>();
  private refetchRunning = false;
  private readonly minIntervalMs: number;
  private lastSendAt = 0;
  private paceChain: Promise<void> = Promise.resolve();

  constructor(
    private readonly channel: DatagramChannel,
    options: SessionOptions = {},
  ) {
    super();
    this.minIntervalMs = 1000 / (options.rateLimitRps ?? 5);
    channel.on('message', (data) => this.dispatch(data));
    channel.on('close', (error) => this.onChannelClosed(error));
  }

  /** Complete a DTLS handshake with an appliance and wrap it in a session. */
  static async connect(options: DtlsChannelOptions & SessionOptions): Promise<DtlsCoapSession> {
    return new DtlsCoapSession(await DtlsChannel.open(options), options);
  }

  get isClosed(): boolean {
    return this.closed;
  }

  /** The DTLS fragment length in force, which caps every message. */
  get negotiatedFragmentLength(): number | undefined {
    return this.channel.negotiatedFragmentLength;
  }

  /**
   * Derive a key from the DTLS session (TLS 1.2 PRF), for OCF ownership
   * transfer's OwnerPSK. Throws on a transport that cannot export one.
   */
  exportKey(label: string, seed: Buffer, length: number): Buffer {
    if (!this.channel.exportKey) throw new Error('this transport cannot export keying material');
    return this.channel.exportKey(label, seed, length);
  }

  // -- requests ---------------------------------------------------------------

  /**
   * Read a resource. Reassembles a block-wise response on one token.
   * `timeoutMs` bounds the whole transfer, pacing included.
   */
  async get(target: RequestTarget, timeoutMs = 10000): Promise<CoapResponse> {
    this.checkLive();
    // RFC 7959 2.4: restart once if the representation changes mid-transfer.
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        return await this.getOnce(target, timeoutMs);
      } catch (error) {
        if (!(error instanceof EtagChanged)) throw error;
      }
    }
    throw new BlockwiseError('representation kept changing mid-transfer');
  }

  private async getOnce(target: RequestTarget, timeoutMs: number): Promise<CoapResponse> {
    const token = this.nextToken();
    const accumulator = new Block2Accumulator(token);
    const deadline = Date.now() + timeoutMs;
    let etag: Buffer | undefined;
    while (!accumulator.complete) {
      const num = accumulator.expectedNumber;
      await this.pace();
      const message = await this.exchangeBlock(token, target, num, accumulator.szx, deadline);
      if (isSuccess(message.code)) {
        const blockEtag = optionValues(message.options, OPT_ETAG)[0];
        if (accumulator.blocksReceived === 0) {
          etag = blockEtag;
        } else if (etag !== undefined && !(blockEtag && blockEtag.equals(etag))) {
          throw new EtagChanged();
        }
      }
      accumulator.add(message);
    }
    return { code: accumulator.code, payload: accumulator.payload };
  }

  /**
   * Send one block request and return its response, retransmitting the
   * byte-identical datagram: a fresh message ID per attempt would present
   * each retry as a new request the appliance may answer separately.
   */
  private async exchangeBlock(
    token: Buffer,
    target: RequestTarget,
    num: number,
    szx: number,
    deadline: number,
  ): Promise<CoapMessage> {
    const exchange = this.register(token);
    const datagram = buildGet({
      type: TYPE_CON,
      mid: exchange.mid,
      token,
      target,
      blockNumber: num > 0 ? num : undefined,
      blockSzx: szx,
    });
    try {
      if (num === 0) {
        const primed = await this.sendPrimer(exchange, target);
        if (primed) return primed;
      }
      for (let attempt = 0; attempt < BLOCK_MAX_ATTEMPTS; attempt += 1) {
        this.checkLive();
        if (Date.now() >= deadline) throw this.readTimeout(num);
        this.send(datagram);
        for (;;) {
          if (exchange.error) throw exchange.error;
          for (let message = exchange.messages.shift(); message; message = exchange.messages.shift()) {
            // Anything else is a retransmit of an earlier block.
            if (blockNumMatches(message, num, szx)) return message;
          }
          const remaining = deadline - Date.now();
          if (remaining <= 0) {
            if (exchange.acknowledged) throw this.readTimeout(num);
            break;
          }
          // Once acknowledged, the response is coming separately and
          // retransmitting would only repeat the request.
          const wait = exchange.acknowledged
            ? remaining
            : Math.min(BLOCK_ACK_TIMEOUT_MS, Math.max(100, remaining));
          if (!(await exchange.wait(wait))) {
            if (exchange.acknowledged) throw this.readTimeout(num);
            break;
          }
        }
      }
      throw this.readTimeout(num);
    } finally {
      this.unregister(exchange);
    }
  }

  /**
   * Set the size of block 0 before a read under a fragment length. A NON GET
   * with Block2 NUM 0 stores the requested size under the token without
   * reaching the handler; the plain GET that follows is cut at that size.
   * Returns block 0 if the server answered the primer itself.
   */
  private async sendPrimer(exchange: Exchange, target: RequestTarget): Promise<CoapMessage | undefined> {
    const szx = block2Szx(this.negotiatedFragmentLength);
    if (szx === undefined) return undefined;
    this.checkLive();
    this.send(
      buildGet({
        type: TYPE_NON,
        mid: this.nextMid(),
        token: exchange.token,
        target,
        blockNumber: 0,
        blockSzx: szx,
      }),
    );
    if (!(await exchange.wait(PRIMER_SETTLE_MS))) return undefined;
    if (exchange.error) throw exchange.error;
    const message = exchange.messages.shift();
    return message && blockNumMatches(message, 0, szx) ? message : undefined;
  }

  /**
   * Write a CBOR body to a resource. Sent once by default: appliances do
   * not reliably de-duplicate a retransmitted write, so a lost one is the
   * caller's to decide about. With `retransmit`, for a write that is safe to
   * repeat, the byte-identical request is resent until it is acknowledged
   * or answered; that does not cover a Block1 upload.
   */
  async post(
    target: RequestTarget,
    body: Buffer,
    timeoutMs = 8000,
    behaviour: { retransmit?: boolean } = {},
  ): Promise<CoapResponse> {
    this.checkLive();
    const options = targetOptions(target);
    options.push({ number: OPT_CONTENT_FORMAT, value: CF_CBOR }, { number: OPT_ACCEPT, value: CF_CBOR });
    const limit = this.negotiatedFragmentLength;
    const deadline = Date.now() + timeoutMs;
    // A body that fits one block, and one datagram under any fragment length,
    // goes in a single request; otherwise it is split with Block1.
    if (body.length > 1 << (BLOCK_SZX + 4) || (limit !== undefined && requestSize(options, body) > limit)) {
      return this.postBlockwise(options, body, limit, deadline);
    }
    await this.pace();
    const exchange = this.register(this.nextToken());
    try {
      this.checkLive();
      const datagram = encodeMessage({
        type: TYPE_CON,
        code: METHOD_POST,
        mid: exchange.mid,
        token: exchange.token,
        options,
        payload: body,
      });
      this.send(datagram);
      const message = await this.awaitResponse(exchange, deadline, behaviour.retransmit ? datagram : undefined);
      return { code: message.code, payload: message.payload };
    } finally {
      this.unregister(exchange);
    }
  }

  /**
   * Upload a body too large for one request with Block1 (RFC 7959). Each
   * block is one confirmable POST on a shared token; the appliance answers a
   * non-final block with 2.31 Continue, and the last block with the real
   * response. A non-success answer at any block ends the upload and is
   * returned as-is. Sent once per block, like a plain POST: a lost block is
   * the caller's to retry, because appliances do not de-duplicate writes.
   */
  private async postBlockwise(
    options: CoapOption[],
    body: Buffer,
    limit: number | undefined,
    deadline: number,
  ): Promise<CoapResponse> {
    const szx = block1Szx(options, limit);
    const blockSize = 1 << (szx + 4);
    const count = Math.max(1, Math.ceil(body.length / blockSize));
    // One token for the whole transfer: the appliance correlates the blocks
    // of a Block1 upload by it.
    const token = this.nextToken();
    for (let num = 0; num < count; num += 1) {
      const more = num < count - 1;
      const slice = body.subarray(num * blockSize, (num + 1) * blockSize);
      const blockOptions: CoapOption[] = [
        ...options,
        { number: OPT_BLOCK1, value: blockValue(num, more, szx) },
      ];
      if (num === 0) blockOptions.push({ number: OPT_SIZE1, value: uintToOption(body.length) });
      await this.pace();
      this.checkLive();
      const exchange = this.register(token);
      try {
        this.send(
          encodeMessage({
            type: TYPE_CON,
            code: METHOD_POST,
            mid: exchange.mid,
            token,
            options: blockOptions,
            payload: slice,
          }),
        );
        const message = await this.awaitResponse(exchange, deadline);
        // The appliance refused the write, or finished early: hand it back.
        if (!more || !isSuccess(message.code)) {
          return { code: message.code, payload: message.payload };
        }
        // A continuation must echo the Block1 number it has consumed.
        const echo = optionValues(message.options, OPT_BLOCK1);
        if (echo.length === 1 && blockFields(echo[0]).num !== num) {
          throw new BlockwiseError('appliance acknowledged the wrong Block1 number');
        }
      } finally {
        this.unregister(exchange);
      }
    }
    // Unreachable: the final block returns inside the loop.
    throw new SessionTimeoutError();
  }

  /**
   * Wait for a response to one registered exchange, within the deadline.
   * Given the request's `datagram`, resend it with a doubling interval until
   * the appliance acknowledges it: after an empty ACK the response is coming
   * separately, and a repeat would only be the request again.
   */
  private async awaitResponse(exchange: Exchange, deadline: number, datagram?: Buffer): Promise<CoapMessage> {
    let interval = POST_RETRANSMIT_MS;
    for (;;) {
      if (exchange.error) throw exchange.error;
      const message = exchange.messages.shift();
      if (message) return message;
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new SessionTimeoutError();
      if (!datagram || exchange.acknowledged) {
        await exchange.wait(remaining);
        continue;
      }
      if (await exchange.wait(Math.min(interval, remaining))) continue;
      if (Date.now() >= deadline) throw new SessionTimeoutError();
      this.checkLive();
      this.send(datagram);
      interval *= 2;
    }
  }

  /**
   * CoAP ping: an empty confirmable message. Fire and forget, because the
   * firmware does not reliably answer it; the send itself keeps the
   * appliance's observer state alive.
   */
  ping(): void {
    this.checkLive();
    this.send(encodeMessage({ type: TYPE_CON, code: 0, mid: this.nextMid() }));
  }

  // -- observe ------------------------------------------------------------------

  /**
   * Register an observation. The registration's answer and every later
   * change arrive as `notification` events.
   */
  async subscribe(target: RequestTarget): Promise<void> {
    this.checkLive();
    await this.pace();
    this.checkLive();
    if (this.observations.size >= MAX_OBSERVE_RELATIONS) {
      throw new RangeError('too many observe relations');
    }
    // 8 random bytes: the firmware compares only the incoming token's
    // length, so a short token can collide with one it still holds.
    let token = randomBytes(OBSERVE_TOKEN_BYTES);
    while (this.observations.has(token.toString('hex'))) token = randomBytes(OBSERVE_TOKEN_BYTES);
    const observation: Observation = {
      token,
      href: hrefOf(target.path),
      query: [...(target.query ?? [])],
      legacy: false,
    };
    // Registered before the send, so the answer cannot arrive unknown.
    this.observations.set(token.toString('hex'), observation);
    try {
      this.sendObserve(observation, OBSERVE_REGISTER);
    } catch (error) {
      this.observations.delete(token.toString('hex'));
      throw error;
    }
  }

  /** Deregister every relation on one exact path. */
  async unsubscribe(path: readonly string[]): Promise<number> {
    this.checkLive();
    const href = hrefOf(path);
    const matching = [...this.observations.values()].filter((entry) => entry.href === href);
    let firstError: unknown;
    for (const observation of matching) {
      try {
        await this.pace();
        this.sendObserve(observation, OBSERVE_DEREGISTER);
      } catch (error) {
        firstError ??= error;
      } finally {
        this.retire(observation);
      }
    }
    if (firstError) throw firstError;
    return matching.length;
  }

  /** The hrefs this session holds a relation on. */
  get observedHrefs(): string[] {
    return [...new Set([...this.observations.values()].map((entry) => entry.href))];
  }

  private sendObserve(observation: Observation, value: Buffer): void {
    const options = targetOptions({ path: pathOf(observation.href), query: observation.query });
    options.push({ number: OPT_OBSERVE, value }, { number: OPT_ACCEPT, value: CF_CBOR });
    this.send(
      encodeMessage({
        type: TYPE_CON,
        code: METHOD_GET,
        mid: this.nextMid(),
        token: observation.token,
        options,
      }),
    );
  }

  private retire(observation: Observation): void {
    this.observations.delete(observation.token.toString('hex'));
    this.refetchPending.delete(observation.token.toString('hex'));
  }

  // -- lifecycle ----------------------------------------------------------------

  /** Deregister observations, send close_notify and release the socket. */
  async close(): Promise<void> {
    if (this.closed) return;
    for (const observation of [...this.observations.values()]) {
      try {
        await this.pace();
        if (this.closed) break;
        this.sendObserve(observation, OBSERVE_DEREGISTER);
      } catch {
        break; // best effort
      }
    }
    this.finish(undefined);
    await this.channel.close();
  }

  private onChannelClosed(error?: Error): void {
    if (this.closed) return;
    this.finish(error ?? new SessionClosedError('the appliance closed the session'));
  }

  private finish(error: Error | undefined): void {
    this.closed = true;
    this.observations.clear();
    this.refetchPending.clear();
    for (const exchange of this.byMid.values()) {
      exchange.error ??= error ?? new SessionClosedError();
      exchange.signal();
    }
    this.emit('close', error);
  }

  private checkLive(): void {
    if (this.closed) throw new SessionClosedError();
  }

  // -- plumbing -----------------------------------------------------------------

  private send(datagram: Buffer): void {
    this.checkLive();
    const limit = this.negotiatedFragmentLength;
    if (limit !== undefined && datagram.length > limit) {
      throw new RangeError(
        `a CoAP message of ${datagram.length} bytes exceeds the negotiated fragment length of ${limit}`,
      );
    }
    this.channel.send(datagram);
    this.lastSendAt = Date.now();
  }

  /** Wait out the rate limit. Concurrent callers are spaced, in order. */
  private pace(): Promise<void> {
    const turn = this.paceChain.then(async () => {
      const remaining = this.minIntervalMs - (Date.now() - this.lastSendAt);
      if (remaining > 0 && !this.closed) {
        await new Promise((resolve) => setTimeout(resolve, remaining));
      }
      this.lastSendAt = Date.now(); // reserve the slot for this caller
    });
    this.paceChain = turn;
    return turn;
  }

  private nextMid(): number {
    do {
      this.mid = (this.mid + 1) & 0xffff;
    } while (this.byMid.has(this.mid));
    return this.mid;
  }

  private nextToken(): Buffer {
    this.tokenCounter = (this.tokenCounter + 1) >>> 0;
    const token = Buffer.alloc(REQUEST_TOKEN_BYTES);
    token.writeUInt32BE(this.tokenCounter);
    return token;
  }

  private register(token: Buffer): Exchange {
    const exchange = new Exchange(token, this.nextMid());
    this.byToken.set(token.toString('hex'), exchange);
    this.byMid.set(exchange.mid, exchange);
    return exchange;
  }

  private unregister(exchange: Exchange): void {
    const key = exchange.token.toString('hex');
    if (this.byToken.get(key) === exchange) this.byToken.delete(key);
    this.byMid.delete(exchange.mid);
  }

  private dispatch(datagram: Buffer): void {
    if (this.closed) return;
    let classification;
    try {
      classification = classify(datagram);
    } catch (error) {
      if (error instanceof MalformedMessageError) return;
      throw error;
    }
    const { message } = classification;

    // ACK any CON from the appliance, or it retransmits.
    if (classification.acknowledgement) {
      try {
        this.send(classification.acknowledgement);
      } catch {
        // The session is going down; the close path reports it.
      }
    }

    // An empty ACK means "separate response coming". Neither it nor a reset
    // carries a token, so both are matched by message ID.
    if (classification.kind === 'empty_ack' || classification.kind === 'reset') {
      const exchange = this.byMid.get(message.mid);
      if (!exchange) return;
      if (classification.kind === 'empty_ack') exchange.acknowledged = true;
      else if (exchange.messages.length === 0) exchange.error ??= new SessionResetError();
      exchange.signal();
      return;
    }
    if (classification.kind !== 'response') return;

    const key = message.token.toString('hex');
    const exchange = this.byToken.get(key);
    if (exchange) {
      exchange.messages.push(message);
      exchange.signal();
      return;
    }
    const observation = this.observations.get(key);
    if (observation) this.onObservation(observation, message);
    // Anything else is a stale token: dropped.
  }

  private onObservation(observation: Observation, message: CoapMessage): void {
    if (message.code !== CODE_CONTENT) {
      this.retire(observation);
      this.emit('observeError', observation.href, message.code);
      return;
    }
    const block2 = optionValues(message.options, OPT_BLOCK2);
    let partial = false;
    if (block2.length > 0) {
      if (block2.length !== 1 || block2[0].length > 3) return;
      const fields = blockFields(block2[0]);
      partial = fields.more || fields.num > 0;
    }

    const observe = optionValues(message.options, OPT_OBSERVE);
    let registration = false;
    let sequence: number | undefined;
    if (observe.length > 0) {
      if (observe.length !== 1 || observe[0].length > 3) return;
      sequence = observe[0].reduce((value, byte) => value * 256 + byte, 0);
      const now = Date.now();
      const previous = observation.sequence;
      if (previous && now - previous.receivedAt <= OBSERVE_SEQUENCE_RESET_MS) {
        const delta = (sequence - previous.value + OBSERVE_SEQUENCE_MODULUS) % OBSERVE_SEQUENCE_MODULUS;
        if (delta === 0 || delta >= OBSERVE_SEQUENCE_HALF_RANGE) return; // stale
      }
      // Nothing recorded for this token yet: this answers the registration.
      registration = previous === undefined;
      observation.sequence = { value: sequence, receivedAt: now };
      observation.plainMid = undefined;
      observation.legacy = false;
      observation.legacyMid = undefined;
    } else {
      if (observation.sequence) return;
      if (observation.legacy) {
        if (observation.legacyMid === message.mid) return; // a retransmit
        observation.legacyMid = message.mid;
      } else if (observation.plainMid === undefined) {
        // The first plain 2.05 answers the registration. The relation stays
        // probationary until a later packet with another message ID.
        observation.plainMid = message.mid;
        registration = true;
      } else if (observation.plainMid === message.mid) {
        return;
      } else {
        observation.legacy = true;
        observation.legacyMid = message.mid;
      }
    }

    if (partial) {
      this.queueRefetch(observation, registration);
      return;
    }
    this.deliver(observation, message.payload, registration, sequence);
  }

  private deliver(
    observation: Observation,
    payload: Buffer,
    registration: boolean,
    sequence: number | undefined,
  ): void {
    const delivery: ObserveDelivery = {
      href: observation.href,
      payload,
      query: observation.query,
      registration,
      sequence,
      legacy: observation.legacy,
    };
    this.emit('notification', delivery);
  }

  /** Latest wins per relation: a burst collapses into one re-read. */
  private queueRefetch(observation: Observation, registration: boolean): void {
    const key = observation.token.toString('hex');
    if (!this.refetchPending.has(key) && this.refetchPending.size >= MAX_PENDING_REFETCH) return;
    this.refetchPending.set(key, { observation, registration });
    if (!this.refetchRunning) void this.runRefetches();
  }

  private async runRefetches(): Promise<void> {
    this.refetchRunning = true;
    try {
      while (!this.closed && this.refetchPending.size > 0) {
        const [key, entry] = this.refetchPending.entries().next().value as [
          string,
          { observation: Observation; registration: boolean },
        ];
        this.refetchPending.delete(key);
        const { observation } = entry;
        try {
          const response = await this.get(
            { path: pathOf(observation.href), query: observation.query },
            REFETCH_TIMEOUT_MS,
          );
          if (!this.observations.has(key)) continue; // unsubscribed meanwhile
          if (response.code === CODE_CONTENT) {
            this.deliver(observation, response.payload, entry.registration, observation.sequence?.value);
          }
        } catch {
          // The next notification or poll recovers the state.
        }
      }
    } finally {
      this.refetchRunning = false;
    }
  }

  private readTimeout(blockNumber: number): Error {
    const limit = this.negotiatedFragmentLength;
    return limit !== undefined && blockNumber === 0
      ? new FragmentLimitTimeoutError(limit)
      : new SessionTimeoutError();
  }
}

export { formatCode };
