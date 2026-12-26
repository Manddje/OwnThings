/**
 * OCF resources over a CoAP session: CBOR in and out, addressed by href.
 */
import { Encoder } from 'cbor-x';

import { DtlsChannelOptions } from './channel';
import { CODE_CONTENT, formatCode, isSuccess } from './coap';
import { CoapResponse, DtlsCoapSession, ObserveDelivery, SessionOptions, pathOf } from './session';

// Plain CBOR maps with the shortest length header and no record extension,
// which is what Python's cbor2 sends these appliances upstream.
const cbor = new Encoder({ useRecords: false, mapsAsObjects: true, variableMapSize: true });

/** The appliance answered, but not with success. */
export class OcfResponseError extends Error {
  constructor(
    readonly href: string,
    readonly code: number,
    readonly payload: Buffer,
  ) {
    super(`${href} answered ${formatCode(code)}`);
    this.name = 'OcfResponseError';
  }
}

/** A success response whose body was not CBOR. */
export class OcfDecodeError extends Error {
  constructor(
    readonly href: string,
    readonly payload: Buffer,
  ) {
    super(`${href} answered with a body that is not CBOR`);
    this.name = 'OcfDecodeError';
  }
}

export interface OcfLink {
  href: string;
  rt?: string[];
  if?: string[];
}

export interface OcfNotification {
  href: string;
  value: unknown;
  /** This answers the registration, not a later change. */
  registration: boolean;
}

function decode(href: string, payload: Buffer): unknown {
  if (payload.length === 0) return undefined;
  try {
    return cbor.decode(payload);
  } catch {
    throw new OcfDecodeError(href, payload);
  }
}

/**
 * `{ href: rep }` from a Collection's list. Entries without an href are the
 * collection's own metadata, and some firmware lists the collection itself,
 * which is skipped by its `oic.wk.col` type.
 */
export function parseBatch(value: unknown): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!Array.isArray(value)) return out;
  for (const entry of value) {
    if (!entry || typeof entry !== 'object') continue;
    const { href, rep } = entry as { href?: unknown; rep?: unknown };
    if (typeof href !== 'string' || !href || !rep || typeof rep !== 'object' || Array.isArray(rep)) continue;
    const types = (rep as { rt?: unknown }).rt;
    if (Array.isArray(types) && types.includes('oic.wk.col')) continue;
    out[href] = rep;
  }
  return out;
}

export class OcfClient {
  constructor(readonly session: DtlsCoapSession) {
    session.on('notification', (delivery) => this.onNotification(delivery));
  }

  static async connect(options: DtlsChannelOptions & SessionOptions): Promise<OcfClient> {
    return new OcfClient(await DtlsCoapSession.connect(options));
  }

  /** Called for every observed change that decodes. */
  onChange: ((notification: OcfNotification) => void) | undefined;

  /** Read a resource's representation. */
  async read(href: string, options: { query?: string[]; timeoutMs?: number } = {}): Promise<unknown> {
    const response = await this.session.get(
      { path: pathOf(href), query: options.query },
      options.timeoutMs,
    );
    return this.unwrap(href, response);
  }

  /**
   * Write properties to a resource. Returns the appliance's answer, if any.
   * `retransmit` resends an unacknowledged request; only for a write that is
   * safe to repeat.
   */
  async write(
    href: string,
    value: unknown,
    options: { timeoutMs?: number; retransmit?: boolean } = {},
  ): Promise<unknown> {
    const response = await this.session.post(
      { path: pathOf(href) },
      cbor.encode(value),
      options.timeoutMs,
      { retransmit: options.retransmit },
    );
    return this.unwrap(href, response);
  }

  observe(href: string, query?: string[]): Promise<void> {
    return this.session.subscribe({ path: pathOf(href), query });
  }

  /**
   * Derive a key from the DTLS session (TLS 1.2 PRF), for OCF ownership
   * transfer's OwnerPSK. Both ends compute the same bytes; it is never sent.
   */
  exportKey(label: string, seed: Buffer, length: number): Buffer {
    return this.session.exportKey(label, seed, length);
  }

  /** `/oic/d`: device type and identity. */
  device(): Promise<unknown> {
    return this.read('/oic/d');
  }

  /** `/oic/p`: platform, model and firmware. */
  platform(): Promise<unknown> {
    return this.read('/oic/p');
  }

  /**
   * `/oic/res`: the resources the appliance has. Firmware answers either a
   * flat list of links or a list of devices that each carry `links`.
   */
  async resources(): Promise<OcfLink[]> {
    const value = await this.read('/oic/res');
    const out: OcfLink[] = [];
    const visit = (entry: unknown) => {
      if (!entry || typeof entry !== 'object') return;
      const record = entry as Record<string, unknown>;
      if (Array.isArray(record.links)) record.links.forEach(visit);
      else if (typeof record.href === 'string') out.push(record as unknown as OcfLink);
    };
    if (Array.isArray(value)) value.forEach(visit);
    else visit(value);
    return out;
  }

  /**
   * Read a Collection such as `/device/0`: every resource of the appliance
   * in one answer, as `{ href: representation }`. `/oic/res` does not list
   * these resources on most boards; the Collection is where they are.
   */
  async readBatch(href = '/device/0', options: { timeoutMs?: number } = {}): Promise<Record<string, unknown>> {
    return parseBatch(await this.read(href, { timeoutMs: options.timeoutMs ?? 30000 }));
  }

  close(): Promise<void> {
    return this.session.close();
  }

  private unwrap(href: string, response: CoapResponse): unknown {
    if (!isSuccess(response.code)) throw new OcfResponseError(href, response.code, response.payload);
    return decode(href, response.payload);
  }

  private onNotification(delivery: ObserveDelivery): void {
    if (!this.onChange) return;
    let value: unknown;
    try {
      value = decode(delivery.href, delivery.payload);
    } catch {
      return; // the next poll reads it
    }
    this.onChange({ href: delivery.href, value, registration: delivery.registration });
  }
}

export { CODE_CONTENT };
