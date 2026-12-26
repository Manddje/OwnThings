import { randomUUID } from 'node:crypto';

import Homey from 'homey';

import { DiscoveredAppliance, discoverAppliances } from './lib/appliance/discovery';
import { cycleActive } from './lib/devices/cycle';
import type { ChoiceCapability, TvDevice } from './lib/homey/av-device';
import type { CycleDevice } from './lib/homey/cycle-device';
import { ClientCredential, PskSecret, fetchSamsungUuid, mintSelfSignedCredential } from './lib/protocol';

const CREDENTIAL_KEY = 'credential';
const OWNER_CREDENTIAL_KEY = 'ownerCredential';
const OWNER_KEYS_KEY = 'ownerKeys';

class OwnThingsApp extends Homey.App {
  private minting: Promise<ClientCredential> | undefined;
  private mintingOwner: Promise<ClientCredential> | undefined;
  private searching: Promise<DiscoveredAppliance[]> | undefined;

  override async onInit(): Promise<void> {
    this.registerCycleCards();
    this.registerAvCards();
    this.log('OwnThings started');
  }

  /** Flow cards shared by washers, dryers and dishwashers. */
  private registerCycleCards(): void {
    const { flow } = this.homey;
    type Args = { device: CycleDevice };
    flow.getActionCard('cycle_start').registerRunListener(({ device }: Args) => device.start());
    flow.getActionCard('cycle_pause').registerRunListener(({ device }: Args) => device.pause());
    flow.getActionCard('cycle_stop').registerRunListener(({ device }: Args) => device.stop());
    const program = flow.getActionCard('cycle_set_program');
    program.registerArgumentAutocompleteListener('program', async (query: string, { device }: Args) =>
      device.programChoices().filter(({ name }) => name.toLowerCase().includes(query.toLowerCase())),
    );
    program.registerRunListener(({ device, program }: Args & { program: { id: string } }) => device.setProgram(program.id));
    flow
      .getConditionCard('child_lock_is_on')
      .registerRunListener(({ device }: Args) => device.getCapabilityValue('child_lock') === true);
    flow.getConditionCard('cycle_is_running').registerRunListener(({ device }: Args) =>
      cycleActive({
        operational_state: device.getCapabilityValue('operational_state'),
        job_state: device.getCapabilityValue('job_state'),
      }),
    );
  }

  /** Flow cards shared by TVs and soundbars; their choices come from the device. */
  private registerAvCards(): void {
    const { flow } = this.homey;
    type Choice = { id: string; name: string };
    type Args = { device: TvDevice };
    const choices = (capability: ChoiceCapability) => async (query: string, { device }: Args) =>
      device
        .choices(capability)
        .filter(({ title }) => title.toLowerCase().includes(query.toLowerCase()))
        .map(({ id, title }) => ({ id, name: title }));

    const input = flow.getActionCard('av_set_input');
    input.registerArgumentAutocompleteListener('input', choices('media_input'));
    input.registerRunListener(({ device, input }: Args & { input: Choice }) => device.choose('media_input', input.id));

    const sound = flow.getActionCard('av_set_sound_mode');
    sound.registerArgumentAutocompleteListener('mode', choices('sound_mode'));
    sound.registerRunListener(({ device, mode }: Args & { mode: Choice }) => device.choose('sound_mode', mode.id));

    const picture = flow.getActionCard('tv_set_picture_mode');
    picture.registerArgumentAutocompleteListener('mode', choices('picture_mode'));
    picture.registerRunListener(({ device, mode }: Args & { mode: Choice }) => device.choose('picture_mode', mode.id));

    const inputIs = flow.getConditionCard('av_input_is');
    inputIs.registerArgumentAutocompleteListener('input', choices('media_input'));
    inputIs.registerRunListener(
      ({ device, input }: Args & { input: Choice }) => device.getCapabilityValue('media_input') === input.id,
    );
  }

  /**
   * The client certificate every appliance is addressed with. Made once:
   * the first call reads a public UUID from Samsung's servers, without an
   * account, and later calls reuse the stored result offline.
   */
  async getCredential(): Promise<ClientCredential> {
    const stored = this.homey.settings.get(CREDENTIAL_KEY) as ClientCredential | null;
    if (stored?.certPem && stored?.keyPem) return stored;
    this.minting ??= (async () => {
      const credential = await mintSelfSignedCredential(await fetchSamsungUuid());
      this.homey.settings.set(CREDENTIAL_KEY, credential);
      this.log('Created the client certificate');
      return credential;
    })().finally(() => {
      this.minting = undefined;
    });
    return this.minting;
  }

  /**
   * The certificate this Homey takes ownership of an appliance with. Its
   * UUID becomes the appliance's owner and the identity of the key that
   * follows, so it is random and this installation's own: the UUID in
   * {@link getCredential} is public and the same for everyone, and an owner
   * anyone can name would be no owner. Made once, without contacting anything.
   */
  async getOwnerCredential(): Promise<ClientCredential> {
    const stored = this.homey.settings.get(OWNER_CREDENTIAL_KEY) as ClientCredential | null;
    if (stored?.certPem && stored?.keyPem) return stored;
    this.mintingOwner ??= (async () => {
      const credential = await mintSelfSignedCredential(randomUUID());
      this.homey.settings.set(OWNER_CREDENTIAL_KEY, credential);
      this.log('Created the owner certificate');
      return credential;
    })().finally(() => {
      this.mintingOwner = undefined;
    });
    return this.mintingOwner;
  }

  /**
   * Keep the key of an appliance this Homey took ownership of, by the
   * appliance's security UUID. Nothing else holds that key, so it is kept
   * from the moment the transfer ends: if adding the device then fails, or
   * the pairing window is closed, connecting again finds it here.
   */
  rememberOwnerKey(deviceUuid: string, psk: PskSecret): void {
    const keys = (this.homey.settings.get(OWNER_KEYS_KEY) as Record<string, PskSecret> | null) ?? {};
    this.homey.settings.set(OWNER_KEYS_KEY, { ...keys, [deviceUuid.toLowerCase()]: psk });
  }

  /** The key kept for an appliance this Homey owns, if any. */
  ownerKeyFor(deviceUuid: string): PskSecret | undefined {
    const keys = this.homey.settings.get(OWNER_KEYS_KEY) as Record<string, PskSecret> | null;
    const psk = keys?.[deviceUuid.toLowerCase()];
    return psk?.pskIdentity && psk?.pskKey ? psk : undefined;
  }

  /**
   * Where the appliance with this device id answers on the network now, or
   * undefined when a search does not find it. One search serves every
   * device that asks while it runs.
   */
  async locate(deviceId: string): Promise<DiscoveredAppliance | undefined> {
    this.searching ??= discoverAppliances({ log: (message) => this.log(message) }).finally(() => {
      this.searching = undefined;
    });
    const wanted = deviceId.toLowerCase();
    return (await this.searching).find((appliance) => appliance.deviceId.toLowerCase() === wanted);
  }

  /** Hosts of the appliances added before `addedAt`, across all drivers. */
  hostsAddedBefore(addedAt: number): string[] {
    const hosts: string[] = [];
    for (const driver of Object.values(this.homey.drivers.getDrivers())) {
      for (const device of driver.getDevices()) {
        const other = Number(device.getStoreValue('addedAt')) || 0;
        const host = device.getSetting('host');
        if (typeof host === 'string' && host && other < addedAt) hosts.push(host);
      }
    }
    return hosts;
  }
}

export type { OwnThingsApp };
module.exports = OwnThingsApp;
