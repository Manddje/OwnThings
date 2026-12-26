# OwnThings

Samsung appliances on Homey over the local network, with no cloud account.
A Homey counterpart to [LocalThings](https://github.com/mbillow/localthings)
for Home Assistant.

[![Install the test version on Homey](https://img.shields.io/badge/Homey-Install%20the%20test%20version-1F6FEB?style=for-the-badge)](https://homey.app/a/com.manddje.ownthings/test/)

**Status: the Homey app finds appliances on the network itself, or pairs by
IP address, and has drivers for washing machines, dryers, dishwashers,
refrigerators, air conditioners, air purifiers, TVs and soundbars. Reading
has been tried on one real washing machine; the app has not run on a Homey
yet, and the network search, which also follows an appliance to a new
address, has not been tried against a real appliance.**

## Install on a Homey Pro

The easiest way is the [test version in the Homey App Store](https://homey.app/a/com.manddje.ownthings/test/):
open the link, press Install and choose your Homey Pro.

To install from this repository instead, you need Node.js 18 or later and the [Homey CLI](https://apps.developer.homey.app/the-basics/getting-started/homey-cli)
on a computer in the same network as the Homey.

```bash
npm install
```

```bash
homey app install
```

Then add a device and choose OwnThings and the kind of appliance.
The app searches the network and lists the appliances of that kind; choose yours, or
enter its IP address if it is not listed. The first pairing contacts Samsung
once, without an account, to make the client certificate.

## Finding appliances

When you add a device the app asks the network who is there, in two ways at
once, both without a password and both only on the network Homey itself is
on:

- the OCF multicast discovery the SmartThings app uses (`224.0.1.187`, UDP
  port 5683);
- the same question to each address of Homey's subnet in turn, because Wi-Fi
  loses multicast more easily. A subnet larger than 510 addresses is not
  asked whole, only the 253 other addresses of the /24 around Homey's own.

Whatever answers is asked what it is (`/oic/d`), and the pairing screen lists
the ones of the kind you are adding. This takes about five seconds. The list
is only a suggestion of where to connect: pairing itself still asks the
appliance what it is over the encrypted connection. With the app's
certificate that connection is encrypted, but the appliance does not prove
who it is; with a pre-shared key both sides do.

Not found this way: an appliance that is switched off (a TV that is off has
no local connection at all), one on another VLAN or behind a second router,
an older appliance that only has the HTTPS interface on TCP 8888, and one
that is briefly not answering because something just connected to it. Enter
the IP address for those, or search again.

### When the address changes

A device is tied to the appliance's own id, not to its address. When an
appliance stops answering where it was, for instance after a new DHCP lease,
the app runs the same search for that id and connects at the address it
finds; it also takes over a new port after the appliance restarted. The first
search runs as soon as the appliance is unreachable, the next after one and
five minutes, then every fifteen. The new address shows in the device
settings.

This only works where the search does: an appliance on another VLAN, or an
older one on TCP 8888, keeps needing a fixed address in your router, or the
new address typed into the device settings. A TV is found once it is on
again.

To see what the search finds from your own computer:

```bash
npm run search
```

## What each driver does

| Driver | Shows | Controls |
|---|---|---|
| Washer | state, step, time remaining, progress, program, temperature, spin speed, rinses, child lock, remote control, power, energy, water | program, temperature, spin speed, rinses, start, pause, stop |
| Dryer | state, step, time remaining, progress, program, dry level, wrinkle prevention, child lock, remote control, power, energy | program, start, pause, stop |
| Dishwasher | state, step, time remaining, progress, program, child lock, remote control, power, energy, water | program, start, pause, stop |
| Refrigerator | fridge and freezer temperature and setpoint, doors, rapid cooling and freezing, power, energy | setpoints, rapid cooling and freezing |
| Air conditioner | on/off, mode, setpoint, temperature, humidity, fan speed, power, energy | on/off, mode, setpoint, fan speed |
| Air purifier | on/off, fan mode, PM1, PM2.5, PM10, filter life, power, energy | on/off, fan mode |
| TV | on/off, volume, mute, input, sound mode, picture mode | all of these; on by Wake-on-LAN |
| Soundbar | on/off, volume, mute, playing, input, sound mode | all of these, plus next and previous track |

Each device shows only what its appliance reports: after the first full read,
capabilities it does not report are removed. Pickers offer only the modes and
fan levels the appliance has.

Washers, dryers and dishwashers share Flow cards: a program started or
finished, a program is running, child lock, and select a program, start,
pause and stop. Selecting a program, starting and pausing need Smart Control
switched on at the appliance; stopping does not. The program card lists the
programs the appliance itself reports, and selects one without starting it.
A washer also has cards for the water temperature, the spin speed and the
number of rinses, each with what the selected program takes.
On the device itself the program can be picked too, and on a washer the
temperature, spin speed and rinses. A picker takes the place of the plain
value; an appliance without one, such as one on port 8888, keeps the value.
The refrigerator, air conditioner and air purifier have Flow cards for their
own controls and for a fridge door opening.

TVs and soundbars have Flow cards to switch input and sound mode (and picture
mode on a TV), with the choices the device itself lists, and a condition on
the input.

Not yet: oven, range, cooktop, microwave, dehumidifier, robot vacuum;
appliances with several units behind one address (multi-split air
conditioners, ovens with two cavities); discrete-setpoint fridges; swing and
the many per-model extras LocalThings exposes.

## Pre-shared keys (TVs, soundbars, some appliances)

Most appliances accept the app's own certificate. TVs, soundbars and some
other appliances accept only a pre-shared key (PSK) that the SmartThings app
created when it added them. The pairing screen notices this (the appliance
says so in an unauthenticated resource, `/oic/sec/doxm`) and asks for the key,
with the identity filled in where the appliance reports its owner UUID.

The key is not shown anywhere in the SmartThings app. LocalThings documents
the ways owners have read it so far (an iPhone backup, a patched Android app,
rooted Android) in its
[credential guide](https://github.com/mbillow/localthings/blob/main/docs/credential-acquisition.md).
The identity is a UUID; the key is 32 or 64 hexadecimal characters. The key is
stored on Homey for that one device.

A TV that is off has no local connection at all. The app turns it on with
Wake-on-LAN, using the MAC addresses the TV reported while it was on, or one
you enter in the device settings. Over Wi-Fi this needs the TV setting
*Power On with Mobile*.

## Take ownership (no SmartThings key)

If an appliance is not in SmartThings — straight out of the box, or after a
factory reset — Homey can become its owner itself and generate its own key,
without ever reading a key out of SmartThings. Open the *Take ownership*
section on the pairing screen, confirm the appliance has been reset, and press
the button. If the appliance asks for confirmation on its own display, confirm
it there.

This is **opt-in and destructive**: it removes the appliance from SmartThings
and makes Homey the sole owner. Undoing it means another factory reset. The
pairing screen warns about this before it runs.

Under the hood this is OCF ownership transfer with the manufacturer-certificate
method (`oxms` includes `2`), the standards-based method Samsung appliances
advertise:

1. Read `doxm` and `pstat` in the clear. Nothing is written unless the
   appliance is unowned, offers the method, is this driver's kind of appliance
   and reports a security state the app knows how to drive.
2. Select the method and the operation mode, still in the clear.
3. Open a DTLS session with the AES-128-CCM_8 certificate ciphersuite, claim
   ownership and write the owner credential. Both ends derive the OwnerPSK
   from that session; it is never sent.
4. Reconnect with that key, and only over that session write the ACL, mark
   the appliance owned and bring it into normal operation. A key the two ends
   do not share fails here, before the appliance has an owner.

Appliances speak one of two generations of the security resources, and the app
follows what `pstat` reports: `dos` means OCF 1.0 (`/oic/sec/acl2`, onboarding
states), `isop` and `cm` without it mean OIC 1.1 (`/oic/sec/acl`, mode bits),
which is what Samsung's own IoTivity tree implements.

The owner is a random UUID made for this Homey, in a certificate of its own,
not the public UUID the ordinary client certificate carries: an owner anyone
on the network could name would be no owner. The key is kept in the app as
soon as the transfer ends and stored with the device exactly like a
hand-entered PSK. If adding the device fails after that, or the pairing window
is closed, press *Connect* for that appliance again: Homey recognises it as its
own and uses the kept key.

> **Not yet verified on hardware.** The sequence follows the Apache-2.0
> IoTivity reference; the key derivation and the OIC 1.1 forms were checked
> against Samsung's IoTivity tree and the derivation against a live handshake
> with openssl, and the rest is covered by unit tests. It has not been run
> against a real appliance. A write to a security resource can wedge an
> appliance's security stack, so treat it as experimental until confirmed on a
> device.

## Older appliances (HTTPS on TCP 8888)

Some older appliances, including ones with a Wi-Fi dongle,
do not speak OCF. They have an HTTPS interface on TCP 8888 instead, which the
app supports for washers, dryers, dishwashers, fridges, air conditioners and
air purifiers. It translates what that interface reports into the same
resources, so these appliances get the same capabilities and Flow cards.

The pairing screen notices such an appliance and asks for a device token,
which the appliance hands out once:

1. Press *Request token*. For 90 seconds Homey asks the appliance for a token.
2. Meanwhile, switch on Remote Control (or Smart Control) at the appliance.
   If it is on already, switch it off and on again.

The appliance then sends the token to Homey on TCP 8889. If that does not
arrive, get the token from a computer in the same network and paste it into
the pairing screen:

```bash
npm run legacy -- 192.168.1.50 --token
```

`--listen <ip>` sets the address the appliance sends the token to, if the
script picks the wrong one. Allow incoming connections on port 8889 if the
firewall asks. With a token, `LT_DEVICE_TOKEN=<token> npm run legacy --
192.168.1.50` reads the appliance.

These appliances do not push changes, so they are read every 30 seconds.
While Remote Control is off they refuse every request, and the device shows
that. If an appliance stops accepting its token, remove it and add it again.

Not ported from LocalThings for this interface: ovens and cooktops, setting a
course or wash settings (only start, pause and stop), and the energy usage
log.

## What is here

`app.ts`, `drivers/` and `lib/homey/` are the Homey app; `lib/appliance/`
searches the network, finds an appliance at an address and keeps the
connection up; `lib/devices/` turns what an
appliance reports into Homey capabilities.

`lib/protocol/` talks to an appliance the way the SmartThings app does on the
local network: OCF, which is CoAP over DTLS 1.2 with CBOR bodies.

| File | What it does |
|---|---|
| `dtls.ts` | DTLS 1.2 client for the ciphersuites the appliances speak: ECDHE-ECDSA with a client certificate (AES-128-GCM, and AES-128-CCM_8 for ownership transfer), and ECDHE-PSK with a pre-shared key. Optional `max_fragment_length`, and PRF key export for the OwnerPSK. Node.js has no DTLS, so this is written on `node:crypto`. |
| `channel.ts` | Runs that client on a UDP socket: handshake, retransmission, source port. |
| `coap.ts` | CoAP encoding, decoding and block-wise reassembly. |
| `session.ts` | Requests, pacing, observe (push), block-wise reads, Block1 uploads and retransmission of repeatable writes on one session. |
| `credentials.ts` | Reads the public UUID from Samsung's cloud once and mints the client certificate. |
| `ocf.ts` | Read, write and observe resources as plain objects. |
| `plaintext.ts` | Unauthenticated CoAP: which credential an appliance takes, the ports it advertises, the doxm ownership state, and the plaintext writes that start ownership transfer. |
| `otm.ts` | OCF ownership transfer: make Homey the owner of a reset appliance and derive its OwnerPSK (manufacturer-certificate method). |

It has no native modules and one runtime dependency (`cbor-x`).

`lib/legacy/` talks to the older HTTPS interface on TCP 8888: a lenient
HTTP client on TLS 1.0 (`https.ts`), the device token (`token.ts`), the
translation to OCF resources (`translate.ts`) and the client that ties them
together (`client.ts`).

## Try it against an appliance

Needs Node.js 18 or later on a computer in the same network as the appliance.

```bash
npm install
```

```bash
npm run probe -- 192.168.1.50
```

It prints the appliance's type (`/oic/d`), model (`/oic/p`) and resource list
(`/oic/res`). The first run contacts Samsung once, without an account, and
keeps a client certificate in `.probe/`.

- `--mfl` offers `max_fragment_length`. Use it when the handshake times out
  and the appliance drops off Wi-Fi for a few seconds.
- `--port 49154` skips the port search.
- `--dump` writes everything the appliance reports to `.probe/dump-<ip>.json`, with personal and network details removed.
- `--read /power/vs/0` reads one more resource.
- `--observe /power/vs/0` prints changes as the appliance pushes them.
- `--psk-identity <uuid>` connects with a pre-shared key instead; put the key
  in the `LT_PSK_KEY` environment variable rather than on the command line.

It also prints what the appliance says about its credential (`sct`: 1 means
a pre-shared key, 8 a certificate) and the ports it advertises.

An appliance accepts one local connection at a time, so stop anything else
that holds one, such as LocalThings in Home Assistant.

## Tests

```bash
npm test
```

The DTLS tests run a handshake against `openssl s_server`, so OpenSSL has to
be installed. No test needs an appliance.

See [NOTICE.md](NOTICE.md) for the projects this is ported from.
