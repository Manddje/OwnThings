/**
 * One unauthenticated CoAP GET over plain UDP.
 *
 * Appliances answer a few public resources without DTLS, `/oic/sec/doxm`
 * among them, whose `sct` says which credential the device takes. What it
 * says is a hint for the pairing screen, never proof of anything: it is
 * read without authentication. Ported in spirit from smartthings-local's
 * `read_plaintext_ocf_resource` (MIT), single block only.
 */
import { randomBytes } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { isIPv6 } from 'node:net';

import { Decoder } from 'cbor-x';

import { normalizePskIdentity } from './credentials';
import {
  CF_CBOR,
  METHOD_POST,
  OPT_BLOCK2,
  OPT_CONTENT_FORMAT,
  TYPE_CON,
  blockFields,
  buildGet,
  classify,
  encodeMessage,
  isSuccess,
  optionValues,
  targetOptions,
} from './coap';

const cbor = new Decoder({ useRecords: false, mapsAsObjects: true });

/** Where the plaintext stack listens: 5683 normally, 49153 where it shares the address. */
export const PLAINTEXT_PORTS = [5683, 49153];

export async function readPlaintext(
  host: string,
  href: string,
  options: { port?: number; query?: string[]; timeoutMs?: number; retries?: number } = {},
): Promise<unknown> {
  const port = options.port ?? PLAINTEXT_PORTS[0];
  const timeoutMs = options.timeoutMs ?? 1500;
  const attempts = (options.retries ?? 2) + 1;
  const socket = createSocket(isIPv6(host) ? 'udp6' : 'udp4');
  const token = randomBytes(4);
  const mid = randomBytes(2).readUInt16BE();
  const request = buildGet({
    type: TYPE_CON,
    mid,
    token,
    target: { path: href.split('/').filter(Boolean), query: options.query },
  });

  try {
    return await new Promise<unknown>((resolve, reject) => {
      let sent = 0;
      let timer: NodeJS.Timeout | undefined;
      const send = () => {
        if (sent >= attempts) return reject(new Error(`no plaintext answer from ${host}:${port}`));
        sent += 1;
        socket.send(request, port, host);
        timer = setTimeout(send, timeoutMs / attempts);
      };
      socket.on('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      socket.on('message', (datagram, remote) => {
        // A response can come from another port on the same address.
        if (remote.address !== host && remote.address !== `::ffff:${host}`) return;
        let classified;
        try {
          classified = classify(datagram);
        } catch {
          return;
        }
        if (classified.acknowledgement) socket.send(classified.acknowledgement, remote.port, remote.address);
        const message = classified.message;
        if (classified.kind === 'reset' && message.mid === mid) {
          clearTimeout(timer);
          return reject(new Error(`${host}:${port} reset the request`));
        }
        if (classified.kind !== 'response' || !message.token.equals(token)) return;
        clearTimeout(timer);
        if (!isSuccess(message.code)) return reject(new Error(`${host}:${port} answered ${message.code}`));
        const block = optionValues(message.options, OPT_BLOCK2)[0];
        if (block && blockFields(block).more) return reject(new Error(`${href} needs more than one block`));
        try {
          resolve(message.payload.length ? cbor.decode(message.payload) : undefined);
        } catch (error) {
          reject(error);
        }
      });
      socket.bind(0, () => send());
    });
  } finally {
    socket.close();
  }
}

/**
 * One unauthenticated CoAP POST over plain UDP, for the first step of
 * ownership transfer: writing `oxmsel` to `/oic/sec/doxm` while the device is
 * in RFOTM, before any DTLS session. Returns the appliance's response code so
 * the caller can tell a refusal from success. Single block only.
 */
export async function writePlaintext(
  host: string,
  href: string,
  body: Buffer,
  options: { port?: number; query?: string[]; timeoutMs?: number; retries?: number } = {},
): Promise<{ code: number; payload: Buffer }> {
  const port = options.port ?? PLAINTEXT_PORTS[0];
  const timeoutMs = options.timeoutMs ?? 3000;
  const attempts = (options.retries ?? 1) + 1;
  const socket = createSocket(isIPv6(host) ? 'udp6' : 'udp4');
  const token = randomBytes(4);
  const mid = randomBytes(2).readUInt16BE();
  const requestOptions = targetOptions({ path: href.split('/').filter(Boolean), query: options.query });
  requestOptions.push({ number: OPT_CONTENT_FORMAT, value: CF_CBOR });
  const request = encodeMessage({ type: TYPE_CON, code: METHOD_POST, mid, token, options: requestOptions, payload: body });

  try {
    return await new Promise<{ code: number; payload: Buffer }>((resolve, reject) => {
      let sent = 0;
      let timer: NodeJS.Timeout | undefined;
      const send = () => {
        if (sent >= attempts) return reject(new Error(`no plaintext answer from ${host}:${port}`));
        sent += 1;
        socket.send(request, port, host);
        timer = setTimeout(send, timeoutMs / attempts);
      };
      socket.on('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      socket.on('message', (datagram, remote) => {
        if (remote.address !== host && remote.address !== `::ffff:${host}`) return;
        let classified;
        try {
          classified = classify(datagram);
        } catch {
          return;
        }
        if (classified.acknowledgement) socket.send(classified.acknowledgement, remote.port, remote.address);
        const message = classified.message;
        if (classified.kind === 'reset' && message.mid === mid) {
          clearTimeout(timer);
          return reject(new Error(`${host}:${port} reset the request`));
        }
        if (classified.kind !== 'response' || !message.token.equals(token)) return;
        clearTimeout(timer);
        resolve({ code: message.code, payload: message.payload });
      });
      socket.bind(0, () => send());
    });
  } finally {
    socket.close();
  }
}

/** Credential-type bits of doxm's `sct` (OCF oic.sec.credtype). */
const SCT_PSK = 0x1;
const SCT_CERTIFICATE = 0x8;

export interface CredentialHint {
  sct?: number;
  /** `devowneruuid`, the OwnerPSK identity, when the device is owned. */
  ownerUuid?: string;
  /** `deviceuuid`, the device's own OCF security UUID. */
  deviceUuid?: string;
}

/** PSK bit set and certificate bit clear: every such unit so far refused certificates. */
export function suggestsPsk(hint: CredentialHint): boolean {
  return hint.sct !== undefined && (hint.sct & SCT_PSK) !== 0 && (hint.sct & SCT_CERTIFICATE) === 0;
}

/** `sct` and `devowneruuid` from plaintext doxm, or an empty hint. Never throws. */
export async function readCredentialHint(host: string, ports: readonly number[] = PLAINTEXT_PORTS): Promise<CredentialHint> {
  for (const port of ports) {
    let body: unknown;
    try {
      body = await readPlaintext(host, '/oic/sec/doxm', { port });
    } catch {
      continue;
    }
    if (!body || typeof body !== 'object') continue;
    const { sct, devowneruuid, deviceuuid } = body as { sct?: unknown; devowneruuid?: unknown; deviceuuid?: unknown };
    const hint: CredentialHint = {};
    if (typeof sct === 'number' && Number.isInteger(sct)) hint.sct = sct;
    try {
      // An unowned device reports the nil UUID, which this refuses.
      hint.ownerUuid = normalizePskIdentity(devowneruuid);
    } catch {
      // No suggestion then.
    }
    try {
      hint.deviceUuid = normalizePskIdentity(deviceuuid);
    } catch {
      // Not reported.
    }
    return hint;
  }
  return {};
}

/** What the plaintext doxm says about ownership, for the take-ownership path. */
export interface DoxmState {
  /** The device is owned; ownership transfer needs it reset to RFOTM first. */
  owned: boolean;
  /** The ownership-transfer methods the device offers (OCF oxms). */
  oxms: number[];
  /** The device's own OCF UUID (`deviceuuid`), the OwnerPSK's second seed half. */
  deviceUuid?: string;
  sct?: number;
  /** The plaintext port that answered, for the writes that follow. */
  port?: number;
}

/**
 * Read `/oic/sec/doxm` in plaintext for the take-ownership precondition
 * check: whether the device is still owned, which methods it offers, and its
 * device UUID. Throws when nothing answers, so a caller can report it.
 */
export async function readDoxmState(host: string, ports: readonly number[] = PLAINTEXT_PORTS): Promise<DoxmState> {
  let lastError: unknown;
  for (const port of ports) {
    let body: unknown;
    try {
      body = await readPlaintext(host, '/oic/sec/doxm', { port });
    } catch (error) {
      lastError = error;
      continue;
    }
    if (!body || typeof body !== 'object') continue;
    const record = body as { owned?: unknown; oxms?: unknown; deviceuuid?: unknown; sct?: unknown };
    const oxms = Array.isArray(record.oxms)
      ? record.oxms.filter((value): value is number => typeof value === 'number' && Number.isInteger(value))
      : [];
    const state: DoxmState = { owned: record.owned === true, oxms, port };
    if (typeof record.sct === 'number' && Number.isInteger(record.sct)) state.sct = record.sct;
    try {
      state.deviceUuid = normalizePskIdentity(record.deviceuuid);
    } catch {
      // An unowned device may still report a device UUID; absence is allowed.
    }
    return state;
  }
  throw lastError instanceof Error ? lastError : new Error(`no plaintext doxm from ${host}`);
}

/**
 * The DTLS ports the appliance advertises for its doxm link, read from
 * plaintext `/oic/res?rt=oic.r.doxm`. Most boards use 49152 to 49160, but
 * some (TVs among them) listen elsewhere. Only `coaps` endpoints count, and
 * the answer is a candidate list, proven by the handshake. Never throws.
 */
export async function advertisedPorts(host: string, ports: readonly number[] = PLAINTEXT_PORTS): Promise<number[]> {
  for (const port of ports) {
    let body: unknown;
    try {
      body = await readPlaintext(host, '/oic/res', { port, query: ['rt=oic.r.doxm'] });
    } catch {
      continue;
    }
    const found = securePorts(body);
    if (found.length) return found;
  }
  return [];
}

/** `coaps` ports in a discovery answer: `eps` (OCF 1.x) or `p.port` with `sec` (OIC 1.1). */
export function securePorts(body: unknown): number[] {
  const links: unknown[] = [];
  const visit = (value: unknown) => {
    if (Array.isArray(value)) return value.forEach(visit);
    if (!value || typeof value !== 'object') return;
    const record = value as Record<string, unknown>;
    if (Array.isArray(record.links)) record.links.forEach(visit);
    if ('href' in record) links.push(record);
  };
  visit(body);
  const ports: number[] = [];
  const add = (port: unknown) => {
    if (typeof port === 'number' && Number.isInteger(port) && port > 0 && port < 65536 && !ports.includes(port)) {
      ports.push(port);
    }
  };
  for (const link of links as Record<string, unknown>[]) {
    for (const endpoint of Array.isArray(link.eps) ? link.eps : []) {
      const ep = (endpoint as { ep?: unknown })?.ep;
      const match = typeof ep === 'string' ? /^coaps:\/\/(?:\[[^\]]*\]|[^/:@]+):(\d+)$/i.exec(ep) : null;
      if (match) add(Number(match[1]));
    }
    const policy = link.p as { sec?: unknown; port?: unknown } | undefined;
    if (policy && policy.sec === true) add(policy.port);
  }
  return ports;
}
