import { isIP } from 'node:net';

import Homey from 'homey';

import type { OwnThingsApp } from '../../app';
import { deviceInfo, discoverAppliances } from '../appliance/discovery';
import { ApplianceIdentity, NoApplianceError, probe } from '../appliance/pairing';
import { ApplianceType } from '../devices/common';
import { LegacyClient, LegacyHttpError, TokenRejectedError } from '../legacy/client';
import { LEGACY_PORT, request as legacyRequest } from '../legacy/https';
import { CallbackCertificateRejectedError, CallbackPortUnavailableError, obtainDeviceToken } from '../legacy/token';
import { OCF_TYPES } from '../legacy/translate';
import {
  ApplianceCredential,
  CredentialHint,
  OwnerKeyRejectedError,
  OwnershipIncompleteError,
  OwnershipPreconditionError,
  PLAINTEXT_PORTS,
  PskSecret,
  advertisedPorts,
  normalizePskIdentity,
  normalizePskKey,
  readCredentialHint,
  readPlaintext,
  suggestsPsk,
  takeOwnership,
} from '../protocol';

interface ProbeRequest {
  host?: string;
  /** The plaintext port the search found this appliance on. */
  plaintextPort?: number;
  pskIdentity?: string;
  pskKey?: string;
  /** A device token for an appliance on the 8888 bridge. */
  token?: string;
}

/** One appliance of this driver's type that the search found. */
interface FoundAppliance {
  host: string;
  plaintextPort: number;
  name: string;
  /** Already a device of this driver. */
  added: boolean;
}

interface SearchResult {
  appliances: FoundAppliance[];
  /** Devices of another type were found too. */
  others: boolean;
}

/** Asks the pair view for a device token: the appliance answers on 8888 only. */
interface NeedsToken {
  needsToken: true;
}

/** A token request running in the background of a pairing session. */
interface TokenRequest {
  state: 'waiting' | 'done' | 'failed';
  token?: string;
  error?: string;
}

const TOKEN_TIMEOUT_MS = 90000;

/** An ownership transfer running in the background of a pairing session. */
interface OwnershipRequest {
  state: 'waiting' | 'done' | 'failed';
  /** What `Homey.createDevice` takes, once the transfer is done. */
  device?: object;
  error?: string;
}

/** Asks the pair view for a pre-shared key, with the owner UUID when doxm has one. */
interface NeedsPsk {
  needsPsk: true;
  ownerUuid?: string;
  /** The device said it takes only a PSK, rather than failing a certificate. */
  pskOnly: boolean;
}

/** Pairing, by a search of the network or by IP address, shared by every appliance type. */
export abstract class ApplianceDriver extends Homey.Driver {
  protected abstract readonly type: ApplianceType;

  override async onPair(session: Parameters<Homey.Driver['onPair']>[0]): Promise<void> {
    session.setHandler('search', async () => this.search());
    let tokenRequest: TokenRequest | undefined;
    let tokenHost: string | undefined;
    let abort = new AbortController();
    let closed = false;
    // One request at a time: they share the port the appliance calls back on.
    let last: Promise<unknown> = Promise.resolve();
    session.setHandler('probe', async (request: ProbeRequest) => this.probe(request ?? {}));
    // Getting a token waits for the owner at the appliance, longer than one
    // call to the pair view may take, so it runs in the background and the
    // view asks how it is going.
    session.setHandler('legacy_token_start', async (request: { host?: string }) => {
      const host = String(request?.host ?? '').trim();
      if (tokenRequest?.state === 'waiting' && (!host || host === tokenHost)) return tokenRequest;
      if (isIP(host) === 0) throw new Error(this.homey.__('errors.invalid_host'));
      // Another appliance was chosen: its request replaces the one running.
      abort.abort();
      abort = new AbortController();
      if (closed) abort.abort();
      const { signal } = abort;
      const current: TokenRequest = { state: 'waiting' };
      tokenRequest = current;
      tokenHost = host;
      last = last.then(() => this.requestToken(host, signal)).then(
        (token) => Object.assign(current, token ? { state: 'done', token } : { state: 'failed', error: this.homey.__('errors.token_timeout') }),
        (error: Error) => Object.assign(current, { state: 'failed', error: this.tokenError(error) }),
      );
      return current;
    });
    session.setHandler('legacy_token_status', async () => tokenRequest ?? { state: 'failed' });
    // Taking ownership can wait on a confirmation at the appliance, also
    // longer than one call may take, and must not be cut short: it runs in
    // the background and finishes even if the pair view goes away. The pair
    // view starts it only after its warning step.
    let ownership: OwnershipRequest | undefined;
    let ownershipHost: string | undefined;
    session.setHandler('ownership_start', async (request: { host?: string; plaintextPort?: number }) => {
      const host = String(request?.host ?? '').trim();
      if (ownership?.state === 'waiting') {
        // One at a time: a second transfer to the same appliance would undo the first.
        if (!host || host === ownershipHost) return ownership;
        throw new Error(this.homey.__('errors.ownership_busy'));
      }
      if (isIP(host) === 0) throw new Error(this.homey.__('errors.invalid_host'));
      const current: OwnershipRequest = { state: 'waiting' };
      ownership = current;
      ownershipHost = host;
      this.probeTakeOwnership(host, request?.plaintextPort).then(
        (device) => Object.assign(current, { state: 'done', device }),
        (error: Error) => Object.assign(current, { state: 'failed', error: error.message }),
      );
      return current;
    });
    session.setHandler('ownership_status', async () => ownership ?? { state: 'failed' });
    session.setHandler('disconnect', async () => {
      closed = true;
      abort.abort();
    });
  }

  /** The appliances of this type on the network, for the pair view to offer. */
  private async search(): Promise<SearchResult> {
    let found;
    try {
      found = await discoverAppliances({ log: (message) => this.log(message) });
    } catch (error) {
      this.error('The network search failed', error);
      throw new Error(this.homey.__('errors.search_failed'));
    }
    const mine = found.filter((appliance) => appliance.types.includes(this.type.deviceType));
    const paired = new Set(this.getDevices().map((device) => String(device.getData().id).toLowerCase()));
    this.log(`Search found ${found.length} OCF device(s), ${mine.length} of this type`);
    return {
      appliances: mine.map(({ host, plaintextPort, name, deviceId }) => ({
        host,
        plaintextPort,
        name,
        added: paired.has(deviceId.toLowerCase()),
      })),
      others: found.some((appliance) => !mine.includes(appliance) && appliance.types.some((type) => type.startsWith('oic.d.'))),
    };
  }

  private async requestToken(host: string, signal: AbortSignal): Promise<string | undefined> {
    const app = this.homey.app as unknown as OwnThingsApp;
    return obtainDeviceToken({
      host,
      credential: await app.getCredential(),
      timeoutMs: TOKEN_TIMEOUT_MS,
      signal,
      log: (message) => this.log(`${host}: ${message}`),
    });
  }

  private tokenError(error: Error): string {
    if (error instanceof CallbackPortUnavailableError) return this.homey.__('errors.token_port');
    if (error instanceof CallbackCertificateRejectedError) return this.homey.__('errors.token_certificate');
    this.error('Token request failed', error);
    return error.message;
  }

  private async probe(request: ProbeRequest): Promise<object | NeedsToken> {
    const app = this.homey.app as unknown as OwnThingsApp;
    const host = String(request.host ?? '').trim();
    if (isIP(host) === 0) throw new Error(this.homey.__('errors.invalid_host'));
    const token = String(request.token ?? '').trim();
    if (token) return this.probeLegacy(host, token);

    let psk: PskSecret | undefined;
    if (request.pskIdentity || request.pskKey) {
      // The identity is often filled in for the user; the key never is.
      if (!String(request.pskKey ?? '').trim()) throw new Error(this.homey.__('errors.psk_key_missing'));
      try {
        psk = { pskIdentity: normalizePskIdentity(request.pskIdentity), pskKey: normalizePskKey(request.pskKey) };
      } catch {
        throw new Error(this.homey.__('errors.invalid_psk'));
      }
    }

    // Plaintext and unauthenticated: which credential to try, and where. A
    // host can run more than one OCF stack, so the port the search found the
    // appliance on is asked before the usual ones.
    const plaintextPorts = this.plaintextPorts(request.plaintextPort);
    const [hint, advertised] = await Promise.all([
      psk ? Promise.resolve<CredentialHint>({}) : readCredentialHint(host, plaintextPorts),
      advertisedPorts(host, plaintextPorts),
    ]);
    this.log(`${host}: sct=${hint.sct ?? '?'}, advertised ports ${advertised.join(',') || 'none'}`);

    // An appliance this Homey took ownership of: the key is kept here, so
    // nobody has to type it. Only when doxm still names us as its owner; a
    // reset appliance has none, and takes the usual path below.
    const addedAt = Date.now();
    let identity: ApplianceIdentity | undefined;
    const kept = !psk && hint.deviceUuid ? app.ownerKeyFor(hint.deviceUuid) : undefined;
    if (kept && hint.ownerUuid === kept.pskIdentity) {
      try {
        identity = await probe(host, kept, app.hostsAddedBefore(addedAt), (message) => this.log(message), advertised, {
          quick: true,
        });
        psk = kept;
        this.log(`${host}: connected with the key from taking ownership`);
      } catch (error) {
        if (!(error instanceof NoApplianceError)) throw error;
        this.log(`${host}: the key from taking ownership was not accepted`);
      }
    }
    if (identity) return this.deviceFor(host, identity, addedAt, psk);
    // Saying it takes only a PSK is a strong hint, not a rule: the app's
    // certificate is still tried once, on the ports the device advertises.
    const pskOnly = !psk && suggestsPsk(hint);

    let credential: ApplianceCredential;
    if (psk) {
      credential = psk;
    } else {
      try {
        credential = await app.getCredential();
      } catch (error) {
        this.error('Could not create the client certificate', error);
        throw new Error(this.homey.__('errors.cloud_unreachable'));
      }
    }

    // Nothing answered in plaintext: an older appliance may serve only 8888.
    const silent = hint.sct === undefined && advertised.length === 0;
    if (!psk && silent && (await this.answersOnLegacyPort(host, credential))) return { needsToken: true };

    try {
      identity = await probe(
        host,
        credential,
        app.hostsAddedBefore(addedAt),
        (message) => this.log(message),
        advertised,
        { quick: pskOnly },
      );
    } catch (error) {
      if (!(error instanceof NoApplianceError)) throw error;
      if (psk) throw new Error(this.homey.__('errors.psk_refused'));
      if (pskOnly) return this.needsPsk(hint, true);
      if (!silent && (await this.answersOnLegacyPort(host, credential))) return { needsToken: true };
      // A certificate that is refused everywhere may mean the device wants a PSK.
      return this.needsPsk(hint, false);
    }
    return this.deviceFor(host, identity, addedAt, psk);
  }

  /** The plaintext ports to ask: the one the search found first, then the usual ones. */
  private plaintextPorts(found: unknown): number[] {
    const port = Number(found);
    return Number.isInteger(port) && port > 0 && port < 65536
      ? [port, ...PLAINTEXT_PORTS.filter((other) => other !== port)]
      : [...PLAINTEXT_PORTS];
  }

  private wrongType(types: readonly string[]): Error {
    const actual = types.filter((type) => type.startsWith('oic.d.')).join(', ') || '?';
    return new Error(this.homey.__('errors.wrong_type', { expected: this.homey.__(this.manifest.name), actual }));
  }

  /** What `Homey.createDevice` takes for an appliance that answered, if it is of this driver's type. */
  private deviceFor(host: string, identity: ApplianceIdentity, addedAt: number, psk?: PskSecret): object {
    if (!identity.types.includes(this.type.deviceType)) throw this.wrongType(identity.types);
    this.log(`Found ${identity.model} at ${host}:${identity.port}`);
    return {
      name: identity.model ? `Samsung ${identity.model}` : this.homey.__(this.manifest.name),
      data: { id: identity.deviceId },
      store: { port: identity.port, addedAt, ...(psk ? { psk } : {}) },
      settings: { host, mfl: identity.mfl },
    };
  }

  /** Whether the 8888 bridge serves at this address, for an appliance type it carries. */
  private async answersOnLegacyPort(host: string, credential: ApplianceCredential): Promise<boolean> {
    if (!Object.values(OCF_TYPES).includes(this.type.deviceType) || !('certPem' in credential)) return false;
    try {
      // Without a token the bridge answers 401; any HTTP answer will do.
      const response = await legacyRequest({
        host,
        port: LEGACY_PORT,
        method: 'GET',
        path: '/devices/0',
        credential,
        timeoutMs: 6000,
      });
      this.log(`${host}:${LEGACY_PORT} answered ${response.status}`);
      return true;
    } catch (error) {
      this.log(`${host}:${LEGACY_PORT}: ${(error as Error).message}`);
      return false;
    }
  }

  private async probeLegacy(host: string, token: string): Promise<object> {
    const app = this.homey.app as unknown as OwnThingsApp;
    const credential = await app.getCredential();
    const client = new LegacyClient({ host, credential, token });
    try {
      await client.readAll();
    } catch (error) {
      if (error instanceof TokenRejectedError) throw new Error(this.homey.__('errors.token_rejected'));
      if (error instanceof LegacyHttpError && error.remoteControlOff) {
        throw new Error(this.homey.__('errors.remote_control_off'));
      }
      this.log(`${host}:${LEGACY_PORT}: ${(error as Error).message}`);
      throw new Error(this.homey.__('errors.no_appliance'));
    }
    const identity = client.identity();
    if (!identity.types.includes(this.type.deviceType)) {
      const actual = identity.types.join(', ') || client.deviceType || '?';
      throw new Error(this.homey.__('errors.wrong_type', { expected: this.homey.__(this.manifest.name), actual }));
    }
    this.log(`Found ${identity.model} at ${host}:${LEGACY_PORT}`);
    return {
      name: identity.model ? `Samsung ${identity.model}` : this.homey.__(this.manifest.name),
      data: { id: identity.deviceId },
      store: { transport: 'legacy', port: LEGACY_PORT, token, addedAt: Date.now() },
      settings: { host, mfl: false },
    };
  }

  /**
   * Take ownership of a factory-reset appliance over OCF, then add it with
   * the app-generated key. Everything that can be checked is checked before
   * the first write: that it is this driver's kind of appliance, and (in
   * `takeOwnership`) that it is unowned and in a state the app understands.
   * The transfer establishes an OwnerPSK and proves it on a PSK session
   * before the appliance is marked owned. That key is kept in the app the
   * moment the transfer ends, so nothing after it can lose it: connecting to
   * the appliance again, from any driver, finds it.
   */
  private async probeTakeOwnership(host: string, plaintextPort?: number): Promise<object> {
    const app = this.homey.app as unknown as OwnThingsApp;
    const plaintextPorts = this.plaintextPorts(plaintextPort);

    // Before anything irreversible: is this an appliance of this driver?
    // `/oic/d` answers in plain text. One that does not say is let through.
    const types = await this.plaintextTypes(host, plaintextPorts);
    if (types.some((type) => type.startsWith('oic.d.')) && !types.includes(this.type.deviceType)) {
      throw this.wrongType(types);
    }

    const advertised = await advertisedPorts(host, plaintextPorts);
    if (advertised.length === 0) throw new Error(this.homey.__('errors.ownership_no_secure_port'));

    const addedAt = Date.now();
    let psk: PskSecret;
    try {
      const result = await takeOwnership({
        host,
        securePorts: advertised,
        plaintextPorts,
        credential: await app.getOwnerCredential(),
        mfl: true,
        earlierHosts: app.hostsAddedBefore(addedAt),
        log: (message) => this.log(`${host}: ${message}`),
      });
      psk = result.psk;
      app.rememberOwnerKey(result.deviceUuid, psk);
      this.log(`Took ownership of ${host}; device ${result.deviceUuid} (${result.dialect})`);
    } catch (error) {
      if (error instanceof OwnershipPreconditionError) {
        this.log(`${host}: ${error.message}`);
        throw new Error(this.homey.__(`errors.ownership_${error.reason}`));
      }
      if (error instanceof OwnerKeyRejectedError) {
        // The key check comes before the appliance is marked owned.
        this.error('The appliance did not accept the derived OwnerPSK', error);
        throw new Error(this.homey.__('errors.ownership_key_rejected'));
      }
      if (error instanceof OwnershipIncompleteError) {
        // It may be owned already: this key is then the only way in.
        app.rememberOwnerKey(error.deviceUuid, error.psk);
        this.error('Ownership transfer stopped after the key was agreed', error);
        throw new Error(this.homey.__('errors.ownership_incomplete'));
      }
      this.error('Ownership transfer failed', error);
      throw new Error(this.homey.__('errors.ownership_failed'));
    }

    // Read identity by the ordinary PSK path. The appliance is ours by now
    // and its key is kept, so a failure here is only "try Connect again".
    let identity: ApplianceIdentity;
    try {
      identity = await probe(host, psk, app.hostsAddedBefore(addedAt), (message) => this.log(message), advertised, {});
    } catch (error) {
      this.error('The appliance did not answer with the new key', error);
      throw new Error(this.homey.__('errors.ownership_verify_failed'));
    }
    return this.deviceFor(host, identity, addedAt, psk);
  }

  /** The device types `/oic/d` names in plain text, or none when it does not answer. */
  private async plaintextTypes(host: string, ports: readonly number[]): Promise<string[]> {
    for (const port of ports) {
      try {
        const info = deviceInfo(await readPlaintext(host, '/oic/d', { port }));
        if (info) return info.types;
      } catch {
        // Try the next port.
      }
    }
    return [];
  }

  private needsPsk(hint: CredentialHint, pskOnly: boolean): NeedsPsk {
    return { needsPsk: true, ownerUuid: hint.ownerUuid, pskOnly };
  }
}
