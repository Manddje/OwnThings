/**
 * The CoAP session against a scripted appliance on an in-memory channel.
 */
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';

import { Encoder } from 'cbor-x';

import { DatagramChannel } from '../lib/protocol/channel';
import {
  CoapMessage,
  CoapOption,
  METHOD_GET,
  METHOD_POST,
  OPT_BLOCK1,
  OPT_BLOCK2,
  OPT_OBSERVE,
  OPT_SIZE1,
  OPT_URI_PATH,
  TYPE_ACK,
  TYPE_CON,
  TYPE_NON,
  TYPE_RST,
  blockFields,
  blockValue,
  encodeMessage,
  optionValues,
  parseMessage,
} from '../lib/protocol/coap';
import {
  FragmentLimitTimeoutError,
  SessionClosedError,
  SessionResetError,
  SessionTimeoutError,
} from '../lib/protocol/errors';
import { OcfClient, OcfResponseError } from '../lib/protocol/ocf';
import { DtlsCoapSession, ObserveDelivery, block1Szx, block2Szx } from '../lib/protocol/session';

const cbor = new Encoder({ useRecords: false, mapsAsObjects: true });
const tick = (ms = 5) => new Promise((resolve) => setTimeout(resolve, ms));

/** A channel whose far end is a function the test supplies. */
class FakeChannel extends EventEmitter implements DatagramChannel {
  negotiatedFragmentLength: number | undefined;
  sent: CoapMessage[] = [];
  closed = false;
  onRequest: (message: CoapMessage) => void = () => undefined;

  send(data: Buffer): void {
    const message = parseMessage(data);
    this.sent.push(message);
    // Answer on a later turn, as a socket would.
    setImmediate(() => this.onRequest(message));
  }

  async close(): Promise<void> {
    this.closed = true;
  }

  reply(message: Partial<CoapMessage> & { code: number; mid: number }): void {
    this.emit('message', encodeMessage({ type: TYPE_ACK, ...message }));
  }
}

const hrefOf = (message: CoapMessage) =>
  `/${optionValues(message.options, OPT_URI_PATH).map((value) => value.toString()).join('/')}`;

function setup(rateLimitRps = 1000) {
  const channel = new FakeChannel();
  const session = new DtlsCoapSession(channel, { rateLimitRps });
  return { channel, session };
}

test('reads a resource from a piggybacked response', async () => {
  const { channel, session } = setup();
  channel.onRequest = (request) => {
    assert.equal(request.type, TYPE_CON);
    assert.equal(request.code, METHOD_GET);
    assert.equal(request.token.length, 4);
    assert.equal(hrefOf(request), '/oic/d');
    channel.reply({ code: 0x45, mid: request.mid, token: request.token, payload: Buffer.from('hi') });
  };
  const response = await session.get({ path: ['oic', 'd'] });
  assert.equal(response.code, 0x45);
  assert.equal(response.payload.toString(), 'hi');
});

test('waits through an empty ACK for the separate response, and ACKs it', async () => {
  const { channel, session } = setup();
  channel.onRequest = (request) => {
    if (request.code !== METHOD_GET) return;
    channel.reply({ code: 0, mid: request.mid }); // empty ACK
    setTimeout(
      () => channel.reply({ type: TYPE_CON, code: 0x45, mid: 0x7777, token: request.token, payload: Buffer.from('later') }),
      20,
    );
  };
  const response = await session.get({ path: ['device', '0'] });
  assert.equal(response.payload.toString(), 'later');
  const ack = channel.sent.find((message) => message.type === TYPE_ACK);
  assert.equal(ack?.mid, 0x7777);
  assert.equal(channel.sent.filter((message) => message.code === METHOD_GET).length, 1);
});

test('reassembles a block-wise read on one token', async () => {
  const { channel, session } = setup();
  const body = Buffer.alloc(2500, 7);
  const tokens = new Set<string>();
  channel.onRequest = (request) => {
    if (request.code !== METHOD_GET) return;
    tokens.add(request.token.toString('hex'));
    const requested = optionValues(request.options, OPT_BLOCK2)[0];
    const num = requested ? blockFields(requested).num : 0;
    const chunk = body.subarray(num * 1024, (num + 1) * 1024);
    const more = (num + 1) * 1024 < body.length;
    const options: CoapOption[] = [{ number: OPT_BLOCK2, value: blockValue(num, more, 6) }];
    channel.reply({ code: 0x45, mid: request.mid, token: request.token, options, payload: chunk });
    // A stray retransmit of the previous block must not be spliced in.
    if (num === 1) {
      channel.reply({ code: 0x45, mid: request.mid, token: request.token, options: [{ number: OPT_BLOCK2, value: blockValue(0, true, 6) }], payload: body.subarray(0, 1024) });
    }
  };
  const response = await session.get({ path: ['oic', 'res'] });
  assert.ok(response.payload.equals(body));
  assert.equal(tokens.size, 1);
});

test('primes block 0 under a negotiated fragment length', async () => {
  assert.equal(block2Szx(undefined), undefined);
  assert.equal(block2Szx(4096), undefined);
  assert.equal(block2Szx(1024), 5);
  assert.equal(block2Szx(512), 4);

  const { channel, session } = setup();
  channel.negotiatedFragmentLength = 1024;
  const body = Buffer.alloc(700, 3);
  channel.onRequest = (request) => {
    if (request.type === TYPE_NON) return; // the firmware never answers the primer
    const requested = optionValues(request.options, OPT_BLOCK2)[0];
    const num = requested ? blockFields(requested).num : 0;
    const chunk = body.subarray(num * 512, (num + 1) * 512);
    channel.reply({
      code: 0x45,
      mid: request.mid,
      token: request.token,
      options: [{ number: OPT_BLOCK2, value: blockValue(num, (num + 1) * 512 < body.length, 5) }],
      payload: chunk,
    });
  };
  const response = await session.get({ path: ['device', '0'] });
  assert.ok(response.payload.equals(body));
  const [primer, first] = channel.sent;
  assert.equal(primer.type, TYPE_NON);
  assert.deepEqual(blockFields(optionValues(primer.options, OPT_BLOCK2)[0]), { num: 0, more: false, szx: 5 });
  assert.ok(primer.token.equals(first.token));
  assert.equal(optionValues(first.options, OPT_BLOCK2).length, 0);
});

test('retransmits the identical datagram, then times out', async () => {
  const { channel, session } = setup();
  await assert.rejects(session.get({ path: ['silent'] }, 250), SessionTimeoutError);
  const gets = channel.sent.filter((message) => message.code === METHOD_GET);
  assert.ok(gets.length >= 1);
  assert.equal(new Set(gets.map((message) => message.mid)).size, 1);

  channel.negotiatedFragmentLength = 1024;
  await assert.rejects(session.get({ path: ['silent'] }, 400), FragmentLimitTimeoutError);
});

test('surfaces a reset and an error code', async () => {
  const { channel, session } = setup();
  channel.onRequest = (request) => channel.reply({ type: TYPE_RST, code: 0, mid: request.mid });
  await assert.rejects(session.get({ path: ['x'] }), SessionResetError);

  channel.onRequest = (request) =>
    channel.reply({ code: 0x84, mid: request.mid, token: request.token, payload: Buffer.from('not found') });
  const client = new OcfClient(session);
  await assert.rejects(client.read('/missing'), (error: OcfResponseError) => error.code === 0x84);
});

test('writes CBOR and decodes the answer', async () => {
  const { channel, session } = setup();
  const client = new OcfClient(session);
  channel.onRequest = (request) => {
    assert.equal(request.code, METHOD_POST);
    assert.equal(hrefOf(request), '/power/vs/0');
    assert.deepEqual(cbor.decode(request.payload), { 'x.com.samsung.da.power': 'On' });
    // The exact bytes a standard CBOR encoder produces for this map.
    assert.equal(request.payload.toString('hex'), 'a17678' + Buffer.from('.com.samsung.da.power').toString('hex') + '624f6e');
    channel.reply({ code: 0x44, mid: request.mid, token: request.token, payload: cbor.encode({ ok: 1 }) });
  };
  assert.deepEqual(await client.write('/power/vs/0', { 'x.com.samsung.da.power': 'On' }), { ok: 1 });
});

test('uploads a body larger than one block with Block1', async () => {
  const { channel, session } = setup();
  const body = Buffer.alloc(2500, 9);
  const received: Buffer[] = [];
  const tokens = new Set<string>();
  channel.onRequest = (request) => {
    if (request.code !== METHOD_POST) return;
    tokens.add(request.token.toString('hex'));
    const block1 = optionValues(request.options, OPT_BLOCK1)[0];
    assert.ok(block1, 'every block carries a Block1 option');
    const { num, more, szx } = blockFields(block1);
    assert.equal(szx, 6);
    received[num] = request.payload;
    // Only the first block states the whole size.
    assert.equal(optionValues(request.options, OPT_SIZE1).length, num === 0 ? 1 : 0);
    channel.reply(
      more
        ? { code: 0x5f, mid: request.mid, token: request.token, options: [{ number: OPT_BLOCK1, value: blockValue(num, true, szx) }] }
        : { code: 0x44, mid: request.mid, token: request.token, options: [{ number: OPT_BLOCK1, value: blockValue(num, false, szx) }], payload: cbor.encode({ ok: 1 }) },
    );
  };
  const response = await session.post({ path: ['big'] }, body);
  assert.equal(response.code, 0x44);
  assert.deepEqual(cbor.decode(response.payload), { ok: 1 });
  assert.equal(received.length, 3);
  assert.ok(Buffer.concat(received).equals(body));
  assert.equal(tokens.size, 1, 'one token for the whole transfer');
});

test('shrinks Block1 blocks to the negotiated fragment length', async () => {
  assert.equal(block1Szx([], undefined), 6);
  const szx512 = block1Szx([], 512);
  assert.ok(szx512 < 6, 'a 512-byte fragment forces a smaller block');

  const { channel, session } = setup();
  channel.negotiatedFragmentLength = 512;
  const body = Buffer.alloc(1500, 1);
  const sizes = new Set<number>();
  channel.onRequest = (request) => {
    if (request.code !== METHOD_POST) return;
    const { num, more, szx } = blockFields(optionValues(request.options, OPT_BLOCK1)[0]);
    sizes.add(szx);
    channel.reply(
      more
        ? { code: 0x5f, mid: request.mid, token: request.token, options: [{ number: OPT_BLOCK1, value: blockValue(num, true, szx) }] }
        : { code: 0x44, mid: request.mid, token: request.token, options: [{ number: OPT_BLOCK1, value: blockValue(num, false, szx) }] },
    );
  };
  const response = await session.post({ path: ['x'] }, body);
  assert.equal(response.code, 0x44);
  assert.deepEqual([...sizes], [szx512]);
});

test('hands back a Block1 upload the appliance refuses mid-stream', async () => {
  const { channel, session } = setup();
  channel.onRequest = (request) => {
    if (request.code !== METHOD_POST) return;
    const { num } = blockFields(optionValues(request.options, OPT_BLOCK1)[0]);
    // Reject the second block (4.00 Bad Request).
    channel.reply(
      num === 0
        ? { code: 0x5f, mid: request.mid, token: request.token, options: [{ number: OPT_BLOCK1, value: blockValue(0, true, 6) }] }
        : { code: 0x80, mid: request.mid, token: request.token },
    );
  };
  const response = await session.post({ path: ['y'] }, Buffer.alloc(2500, 2));
  assert.equal(response.code, 0x80);
});

test('lists resources from either /oic/res shape', async () => {
  const { channel, session } = setup();
  const client = new OcfClient(session);
  const answer = (value: unknown) => {
    channel.onRequest = (request) =>
      channel.reply({ code: 0x45, mid: request.mid, token: request.token, payload: cbor.encode(value) });
  };
  answer([{ di: 'abc', links: [{ href: '/oic/d', rt: ['oic.wk.d', 'oic.d.washer'] }, { href: '/power/vs/0' }] }]);
  assert.deepEqual((await client.resources()).map((link) => link.href), ['/oic/d', '/power/vs/0']);
  answer([{ href: '/oic/p', rt: ['oic.wk.p'] }]);
  assert.deepEqual((await client.resources()).map((link) => link.href), ['/oic/p']);
});

test('delivers observations in order and drops stale ones', async () => {
  const { channel, session } = setup();
  const deliveries: ObserveDelivery[] = [];
  session.on('notification', (delivery) => deliveries.push(delivery));
  let token: Buffer = Buffer.alloc(0);
  channel.onRequest = (request) => {
    if (request.code !== METHOD_GET) return;
    token = request.token;
    assert.equal(token.length, 8);
    assert.equal(optionValues(request.options, OPT_OBSERVE)[0].length, 0);
    channel.reply({ code: 0x45, mid: request.mid, token, options: [{ number: OPT_OBSERVE, value: Buffer.from([5]) }], payload: Buffer.from('a') });
  };
  await session.subscribe({ path: ['power', 'vs', '0'] });
  await tick();
  const push = (sequence: number, payload: string) =>
    channel.reply({ type: TYPE_NON, code: 0x45, mid: 100 + sequence, token, options: [{ number: OPT_OBSERVE, value: Buffer.from([sequence]) }], payload: Buffer.from(payload) });
  push(6, 'b');
  push(4, 'stale');
  push(6, 'repeat');
  push(7, 'c');
  assert.deepEqual(deliveries.map((delivery) => delivery.payload.toString()), ['a', 'b', 'c']);
  assert.deepEqual(deliveries.map((delivery) => delivery.registration), [true, false, false]);
  assert.equal(deliveries[0].href, '/power/vs/0');
  assert.deepEqual(session.observedHrefs, ['/power/vs/0']);

  // Deregistration reuses the relation's token with Observe = 1.
  channel.onRequest = () => undefined;
  assert.equal(await session.unsubscribe(['power', 'vs', '0']), 1);
  const dereg = channel.sent.at(-1) as CoapMessage;
  assert.ok(dereg.token.equals(token));
  assert.deepEqual([...optionValues(dereg.options, OPT_OBSERVE)[0]], [1]);
  push(8, 'after');
  assert.equal(deliveries.length, 3);
});

test('trusts a push without the Observe option only after a second packet', async () => {
  const { channel, session } = setup();
  const deliveries: ObserveDelivery[] = [];
  session.on('notification', (delivery) => deliveries.push(delivery));
  let token: Buffer = Buffer.alloc(0);
  channel.onRequest = (request) => {
    if (request.code !== METHOD_GET) return;
    token = request.token;
    channel.reply({ code: 0x45, mid: request.mid, token, payload: Buffer.from('first') });
  };
  await session.subscribe({ path: ['mode', 'vs', '0'] });
  await tick();
  channel.reply({ type: TYPE_NON, code: 0x45, mid: 501, token, payload: Buffer.from('second') });
  channel.reply({ type: TYPE_NON, code: 0x45, mid: 501, token, payload: Buffer.from('retransmit') });
  channel.reply({ type: TYPE_NON, code: 0x45, mid: 502, token, payload: Buffer.from('third') });
  assert.deepEqual(deliveries.map((delivery) => [delivery.payload.toString(), delivery.legacy, delivery.registration]), [
    ['first', false, true],
    ['second', true, false],
    ['third', true, false],
  ]);
});

test('re-reads a notification that carries only the first block', async () => {
  const { channel, session } = setup();
  const client = new OcfClient(session);
  const changes: unknown[] = [];
  client.onChange = (change) => changes.push(change.value);
  const full = cbor.encode({ list: Array.from({ length: 400 }, (_, index) => `item-${index}`) });
  assert.ok(full.length > 1024);
  let observeToken: Buffer = Buffer.alloc(0);
  channel.onRequest = (request) => {
    if (request.code !== METHOD_GET) return;
    if (optionValues(request.options, OPT_OBSERVE).length > 0) {
      observeToken = request.token;
      channel.reply({ code: 0x45, mid: request.mid, token: request.token, options: [{ number: OPT_OBSERVE, value: Buffer.from([1]) }], payload: cbor.encode({ small: true }) });
      return;
    }
    assert.ok(!request.token.equals(observeToken), 'the re-read uses a token of its own');
    const requested = optionValues(request.options, OPT_BLOCK2)[0];
    const num = requested ? blockFields(requested).num : 0;
    channel.reply({
      code: 0x45,
      mid: request.mid,
      token: request.token,
      options: [{ number: OPT_BLOCK2, value: blockValue(num, (num + 1) * 1024 < full.length, 6) }],
      payload: full.subarray(num * 1024, (num + 1) * 1024),
    });
  };
  await client.observe('/course/vs/0');
  await tick();
  channel.reply({
    type: TYPE_NON,
    code: 0x45,
    mid: 900,
    token: observeToken,
    options: [{ number: OPT_OBSERVE, value: Buffer.from([2]) }, { number: OPT_BLOCK2, value: blockValue(0, true, 6) }],
    payload: full.subarray(0, 1024),
  });
  await tick(100);
  assert.deepEqual(changes[0], { small: true });
  assert.equal((changes[1] as { list: string[] }).list.length, 400);
});

test('ends a relation the appliance answers with an error', async () => {
  const { channel, session } = setup();
  const errors: Array<[string, number]> = [];
  session.on('observeError', (href, code) => errors.push([href, code]));
  channel.onRequest = (request) => channel.reply({ code: 0x84, mid: request.mid, token: request.token });
  await session.subscribe({ path: ['gone'] });
  await tick();
  assert.deepEqual(errors, [['/gone', 0x84]]);
  assert.deepEqual(session.observedHrefs, []);
});

test('paces requests', async () => {
  const { channel, session } = setup(20); // 50 ms apart
  channel.onRequest = (request) => channel.reply({ code: 0x45, mid: request.mid, token: request.token });
  const started = Date.now();
  await Promise.all([1, 2, 3, 4].map((index) => session.get({ path: [`r${index}`] })));
  assert.ok(Date.now() - started >= 140, 'four requests take at least three intervals');
  assert.deepEqual(channel.sent.map(hrefOf), ['/r1', '/r2', '/r3', '/r4']);
});

test('fails waiting requests when the appliance drops the session', async () => {
  const { channel, session } = setup();
  const closes: Array<Error | undefined> = [];
  session.on('close', (error) => closes.push(error));
  const pending = session.get({ path: ['slow'] }, 5000);
  await tick();
  channel.emit('close', new Error('socket gone'));
  await assert.rejects(pending, /socket gone/);
  assert.equal(closes.length, 1);
  assert.throws(() => session.ping(), SessionClosedError);
});

test('close deregisters observations and closes the channel', async () => {
  const { channel, session } = setup();
  await session.subscribe({ path: ['a'] });
  session.ping();
  const ping = channel.sent.at(-1) as CoapMessage;
  assert.deepEqual([ping.type, ping.code, ping.token.length], [TYPE_CON, 0, 0]);
  await session.close();
  const dereg = channel.sent.at(-1) as CoapMessage;
  assert.deepEqual([...optionValues(dereg.options, OPT_OBSERVE)[0]], [1]);
  assert.ok(channel.closed);
  assert.ok(session.isClosed);
  await session.close(); // idempotent
});

test('a write is sent once unless it is marked safe to repeat', async () => {
  const { channel, session } = setup();
  channel.onRequest = () => undefined; // the appliance never answers
  await assert.rejects(session.post({ path: ['oic', 'sec', 'doxm'] }, Buffer.from([0xa0]), 2300), SessionTimeoutError);
  assert.equal(channel.sent.length, 1);
});

test('a repeatable write is resent, byte for byte, until it is answered', async () => {
  const { channel, session } = setup();
  let seen = 0;
  channel.onRequest = (request) => {
    seen += 1;
    // The first copy is lost; the appliance answers the second.
    if (seen === 2) channel.reply({ code: 0x44, mid: request.mid, token: request.token });
  };
  const response = await session.post({ path: ['oic', 'sec', 'doxm'] }, Buffer.from([0xa0]), 8000, { retransmit: true });
  assert.equal(response.code, 0x44);
  assert.equal(channel.sent.length, 2);
  // The same message ID and token, so the appliance sees one request.
  assert.equal(channel.sent[1].mid, channel.sent[0].mid);
  assert.ok(channel.sent[1].token.equals(channel.sent[0].token));
});

test('a repeatable write is not resent once the appliance has acknowledged it', async () => {
  const { channel, session } = setup();
  channel.onRequest = (request) => {
    if (request.code !== METHOD_POST) return; // not our own ACK of the separate response
    channel.reply({ code: 0, mid: request.mid }); // empty ACK: the answer comes separately
    setTimeout(
      () => channel.reply({ type: TYPE_CON, code: 0x44, mid: 0x4242, token: request.token }),
      2600,
    );
  };
  const response = await session.post({ path: ['oic', 'sec', 'doxm'] }, Buffer.from([0xa0]), 8000, { retransmit: true });
  assert.equal(response.code, 0x44);
  assert.equal(channel.sent.filter((message) => message.code === METHOD_POST).length, 1);
});
