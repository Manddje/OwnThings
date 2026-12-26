/**
 * Interoperability with a real DTLS stack: `openssl s_server` restricted to
 * the appliance's ciphersuite and demanding a client certificate.
 */
import assert from 'node:assert/strict';
import { ChildProcess, execFileSync, spawn } from 'node:child_process';
import { X509Certificate, createHmac, createPrivateKey } from 'node:crypto';
import { Socket, createSocket } from 'node:dgram';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';

import { DtlsChannel, DtlsChannelOptions } from '../lib/protocol/channel';
import { loadCredential, mintSelfSignedCredential } from '../lib/protocol/credentials';
import { DtlsClient, ownerKeyBlockLength, ownerKeyFromSession, prf } from '../lib/protocol/dtls';
import { DtlsError } from '../lib/protocol/errors';

const dir = mkdtempSync(join(tmpdir(), 'lt-dtls-'));
const servers: ChildProcess[] = [];
let nextPort = 20000 + Math.floor(Math.random() * 20000);
let rsaClient: Pick<DtlsChannelOptions, 'chainDer' | 'privateKey'>;
let ecClient: Pick<DtlsChannelOptions, 'chainDer' | 'privateKey'>;

function ecCertificate(name: string): { cert: string; key: string } {
  const cert = join(dir, `${name}.pem`);
  const key = join(dir, `${name}.key`);
  execFileSync(
    'openssl',
    ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', key, '-out', cert, '-subj', `/CN=${name}`, '-days', '2'],
    { stdio: 'ignore' },
  );
  return { cert, key };
}

before(async () => {
  ecCertificate('appliance');
  rsaClient = loadCredential(await mintSelfSignedCredential('0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0'));
  const ec = ecCertificate('client');
  ecClient = {
    chainDer: [new X509Certificate(readFileSync(ec.cert)).raw],
    privateKey: createPrivateKey(readFileSync(ec.key)),
  };
});

after(() => {
  for (const server of servers) server.kill('SIGKILL');
});

interface Server {
  port: number;
  process: ChildProcess;
  output: () => string;
}

async function startServer(extra: string[] = [], cipher = 'ECDHE-ECDSA-AES128-GCM-SHA256'): Promise<Server> {
  const port = nextPort++;
  const child = spawn(
    'openssl',
    ['s_server', '-dtls1_2', '-4', '-accept', String(port),
      '-cert', join(dir, 'appliance.pem'), '-key', join(dir, 'appliance.key'),
      '-cipher', cipher, '-Verify', '1', '-mtu', '1200', ...extra],
    { stdio: ['pipe', 'pipe', 'pipe'] },
  );
  servers.push(child);
  let output = '';
  child.stdout?.on('data', (chunk) => (output += chunk));
  child.stderr?.on('data', (chunk) => (output += chunk));
  await waitFor(() => output.includes('ACCEPT'), 'the server to listen');
  return { port, process: child, output: () => output };
}

const PSK_IDENTITY = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
const PSK_KEY = '00112233445566778899aabbccddeeff';

/** A server that only accepts the appliance PSK suite, with no certificate. */
async function startPskServer(key = PSK_KEY, extra: string[] = []): Promise<Server> {
  const port = nextPort++;
  const child = spawn(
    'openssl',
    ['s_server', '-dtls1_2', '-4', '-accept', String(port), '-nocert',
      '-psk', key, '-psk_identity', PSK_IDENTITY, '-psk_hint', 'appliance',
      '-cipher', 'ECDHE-PSK-AES128-CBC-SHA256:@SECLEVEL=0', '-mtu', '1200', ...extra],
    { stdio: ['pipe', 'pipe', 'pipe'] },
  );
  servers.push(child);
  let output = '';
  child.stdout?.on('data', (chunk) => (output += chunk));
  child.stderr?.on('data', (chunk) => (output += chunk));
  await waitFor(() => output.includes('ACCEPT'), 'the PSK server to listen');
  return { port, process: child, output: () => output };
}

async function waitFor(condition: () => boolean, what: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

async function exchange(server: Server, channel: DtlsChannel): Promise<void> {
  const received: string[] = [];
  channel.on('message', (data: Buffer) => received.push(data.toString()));
  channel.send(Buffer.from('from-homey\n'));
  await waitFor(() => server.output().includes('from-homey'), 'the server to read our record');
  server.process.stdin?.write('from-appliance\n');
  await waitFor(() => received.join('').includes('from-appliance'), 'a record from the server');
  await channel.close();
}

test('TLS 1.2 PRF matches a known vector', () => {
  // The widely used SHA-256 test vector for the TLS 1.2 PRF.
  const out = prf(
    Buffer.from('9bbe436ba940f017b17652849a71db35', 'hex'),
    'test label',
    Buffer.from('a0ba9f936cda311827a6f796ffd5198c', 'hex'),
    100,
  );
  assert.equal(
    out.toString('hex'),
    'e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa0' +
      '22f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66',
  );
});

test('completes a handshake with an RSA client certificate and exchanges data', async () => {
  const server = await startServer();
  const channel = await DtlsChannel.open({ ...rsaClient, host: '127.0.0.1', port: server.port });
  assert.equal(channel.negotiatedFragmentLength, undefined);
  assert.equal(channel.peerChainDer.length, 1);
  assert.match(new X509Certificate(channel.peerChainDer[0]).subject, /CN=appliance/);
  await exchange(server, channel);
});

test('signs with ECDSA when the client key is P-256', async () => {
  const server = await startServer();
  const channel = await DtlsChannel.open({ ...ecClient, host: '127.0.0.1', port: server.port });
  await exchange(server, channel);
});

test('answers a cookie exchange', async () => {
  const server = await startServer(['-listen']);
  const channel = await DtlsChannel.open({ ...rsaClient, host: '127.0.0.1', port: server.port });
  await exchange(server, channel);
});

test('negotiates max_fragment_length and fragments its own flight to fit', async () => {
  const server = await startServer();
  const channel = await DtlsChannel.open({
    ...rsaClient,
    host: '127.0.0.1',
    port: server.port,
    maxFragmentLength: 512,
  });
  assert.equal(channel.negotiatedFragmentLength, 512);
  assert.throws(() => channel.send(Buffer.alloc(513)), DtlsError);
  await exchange(server, channel);
});

test('fragments the client flight to a small MTU', async () => {
  const server = await startServer();
  const channel = await DtlsChannel.open({ ...rsaClient, host: '127.0.0.1', port: server.port, mtu: 300 });
  await exchange(server, channel);
});

test('refuses a peer the trust callback rejects', async () => {
  const server = await startServer();
  await assert.rejects(
    DtlsChannel.open({
      ...rsaClient,
      host: '127.0.0.1',
      port: server.port,
      verifyPeerChain: () => {
        throw new RangeError('not my appliance');
      },
    }),
    /peer certificate rejected: RangeError/,
  );
});

test('times out when nothing answers', async () => {
  await assert.rejects(
    DtlsChannel.open({ ...rsaClient, host: '127.0.0.1', port: nextPort++, handshakeTimeoutMs: 400 }),
    (error: Error) => error.name === 'HandshakeTimeoutError' || /ECONNREFUSED/.test(error.message),
  );
});

test('a handshake that times out ends with a fatal alert', async () => {
  const sink = createSocket('udp4');
  const types: number[] = [];
  sink.on('message', (datagram) => types.push(datagram[0]));
  await new Promise<void>((resolve) => sink.bind(0, '127.0.0.1', () => resolve()));
  try {
    await assert.rejects(
      DtlsChannel.open({ ...rsaClient, host: '127.0.0.1', port: sink.address().port, handshakeTimeoutMs: 300 }),
      (error: Error) => error.name === 'HandshakeTimeoutError',
    );
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(types.at(-1), 21);
    assert.ok(types.slice(0, -1).every((type) => type === 22));
  } finally {
    sink.close();
  }
});

test('a send that fails during the handshake rejects it and leaves no timer behind', async () => {
  const sink = createSocket('udp4');
  await new Promise<void>((resolve) => sink.bind(0, '127.0.0.1', () => resolve()));
  const send = Socket.prototype.send;
  let failed = false;
  Socket.prototype.send = function (this: Socket, ...args: unknown[]) {
    const callback = args.at(-1) as (error: Error | null) => void;
    if (failed || this === sink) return (send as (...a: unknown[]) => void).apply(this, args);
    failed = true;
    setImmediate(() => callback(Object.assign(new Error('send ENETUNREACH'), { code: 'ENETUNREACH' })));
  } as typeof send;
  const uncaught: Error[] = [];
  const onUncaught = (error: Error) => uncaught.push(error);
  process.on('uncaughtException', onUncaught);
  try {
    await assert.rejects(
      DtlsChannel.open({ ...rsaClient, host: '127.0.0.1', port: sink.address().port, handshakeTimeoutMs: 5000 }),
      /ENETUNREACH/,
    );
    // The first retransmission would have been due after a second.
    await new Promise((resolve) => setTimeout(resolve, 1300));
    assert.deepEqual(uncaught, []);
  } finally {
    Socket.prototype.send = send;
    process.removeListener('uncaughtException', onUncaught);
    sink.close();
  }
});

test('completes an ECDHE-PSK handshake and exchanges data', async () => {
  const server = await startPskServer();
  const channel = await DtlsChannel.open({
    psk: { identity: Buffer.from(PSK_IDENTITY), key: Buffer.from(PSK_KEY, 'hex') },
    host: '127.0.0.1',
    port: server.port,
  });
  await exchange(server, channel);
});

test('pads PSK records of every length and accepts a 32-byte key', async () => {
  const key = PSK_KEY + PSK_KEY;
  const server = await startPskServer(key, ['-listen']);
  const channel = await DtlsChannel.open({
    psk: { identity: Buffer.from(PSK_IDENTITY), key: Buffer.from(key, 'hex') },
    host: '127.0.0.1',
    port: server.port,
  });
  const lines = Array.from({ length: 20 }, (_, index) => `${'x'.repeat(index)}#${index}\n`);
  for (const line of lines) channel.send(Buffer.from(line));
  await waitFor(() => server.output().includes('#19'), 'the server to read every padded record');
  for (const line of lines) assert.ok(server.output().includes(line.trim()), line);
  await exchange(server, channel);
});

test('fails the PSK handshake with the wrong key', async () => {
  const server = await startPskServer();
  await assert.rejects(
    DtlsChannel.open({
      psk: { identity: Buffer.from(PSK_IDENTITY), key: Buffer.alloc(16, 7) },
      host: '127.0.0.1',
      port: server.port,
      handshakeTimeoutMs: 2000,
    }),
  );
});

test('refuses an invalid PSK before sending anything', () => {
  assert.throws(
    () => new DtlsClient({ psk: { identity: Buffer.from('id'), key: Buffer.alloc(20) } }),
    /16 or 32 bytes/,
  );
  assert.throws(
    () => new DtlsClient({ psk: { identity: Buffer.alloc(0), key: Buffer.alloc(16) } }),
    /identity/,
  );
});

// -- OwnerPSK derivation ------------------------------------------------------

/**
 * IoTivity's `pHash` (ca_adapter_net_ssl.c), transliterated statement for
 * statement and deliberately not built on the app's own `prf`: HMAC-SHA256
 * over `label`, `random1`, `random2`, chained through A(i).
 */
function pHash(key: Buffer, label: Buffer, random1: Buffer, random2: Buffer, bufLen: number): Buffer {
  const hmac = (...parts: Buffer[]) => {
    const h = createHmac('sha256', key);
    for (const part of parts) h.update(part);
    return h.digest();
  };
  const dLen = 32;
  const buf: Buffer[] = [];
  let len = 0;
  let A = hmac(label, random1, random2);
  while (len + dLen < bufLen) {
    buf.push(hmac(A, label, random1, random2));
    len += dLen;
    A = hmac(A);
  }
  buf.push(hmac(A, label, random1, random2).subarray(0, bufLen - len));
  return Buffer.concat(buf);
}

/** `CAsslGenerateOwnerPsk`: the key block, then the key block as the secret. */
function referenceOwnerPsk(
  master: Buffer,
  clientRandom: Buffer,
  serverRandom: Buffer,
  keyBlockLen: number,
  label: string,
  ownerId: Buffer,
  deviceId: Buffer,
): Buffer {
  const keyblock = pHash(master, Buffer.from('key expansion'), serverRandom, clientRandom, keyBlockLen);
  return pHash(keyblock, Buffer.from(label), ownerId, deviceId, 16);
}

const OTM_LABEL = 'oic.sec.doxm.mfgcert';
const OWNER_ID = Buffer.from('0f1e2d3c4b5a69788796a5b4c3d2e1f0', 'hex');
const DEVICE_ID = Buffer.from('aaaaaaaabbbbccccddddeeeeeeeeeeee', 'hex');
const CCM8 = 0xc0ae;

test('the owner key is derived from the key block, as the reference does', () => {
  const masterSecret = Buffer.alloc(48, 0x11);
  const clientRandom = Buffer.alloc(32, 0x22);
  const serverRandom = Buffer.alloc(32, 0x33);
  const seed = Buffer.concat([OWNER_ID, DEVICE_ID]);
  for (const suite of [CCM8, 0xc037, 0xc02b]) {
    const keyBlockLength = ownerKeyBlockLength(suite);
    const key = ownerKeyFromSession({ masterSecret, clientRandom, serverRandom, keyBlockLength }, OTM_LABEL, seed, 16);
    assert.equal(
      key.toString('hex'),
      referenceOwnerPsk(masterSecret, clientRandom, serverRandom, keyBlockLength, OTM_LABEL, OWNER_ID, DEVICE_ID).toString('hex'),
    );
    // Not the one-step PRF over the master secret, which the appliance does not compute.
    assert.notEqual(key.toString('hex'), prf(masterSecret, OTM_LABEL, seed, 16).toString('hex'));
  }
  // The reference's table: CCM_8 has no MAC key and a 4-byte IV.
  assert.equal(ownerKeyBlockLength(CCM8), 40);
  assert.equal(ownerKeyBlockLength(0xc037), 96);
  assert.throws(() => ownerKeyBlockLength(0x1301), DtlsError);
});

/**
 * The random of the ServerHello in `s_server -msg` output. openssl dumps
 * each record it sends after a `>>>` line, without naming DTLS messages, so
 * the ServerHello is the sent handshake record whose message type is 2.
 */
function serverRandomOf(output: string): Buffer {
  for (const block of output.split(/^(?=>>>|<<<)/m)) {
    if (!block.startsWith('>>>') || !block.includes('content_type=22')) continue;
    const record = Buffer.from(block.split('\n').slice(1).join('').replace(/[^0-9a-f]/gi, ''), 'hex');
    // Handshake header (12 bytes in DTLS), then the server version (2 bytes).
    if (record[0] === 2 && record.length >= 46) return record.subarray(14, 46);
  }
  throw new Error('the server did not log a ServerHello');
}

test('completes a CCM_8 handshake and exports the owner key the server would derive', async () => {
  const keylog = join(dir, 'ccm8.keys');
  const server = await startServer(['-msg', '-keylogfile', keylog], 'ECDHE-ECDSA-AES128-CCM8:@SECLEVEL=0');
  const channel = await DtlsChannel.open({ ...rsaClient, certSuite: 'ccm8', host: '127.0.0.1', port: server.port });
  const seed = Buffer.concat([OWNER_ID, DEVICE_ID]);
  const key = channel.exportKey(OTM_LABEL, seed, 16);
  await exchange(server, channel);

  // The server's own view of the session: its master secret and the client
  // random from its key log, and the random it sent in its ServerHello.
  await waitFor(() => /^CLIENT_RANDOM /m.test(readFileSync(keylog, 'utf8')), 'the server key log');
  const [, clientRandom, masterSecret] = /^CLIENT_RANDOM ([0-9a-f]{64}) ([0-9a-f]{96})$/m.exec(readFileSync(keylog, 'utf8'))!;
  const expected = referenceOwnerPsk(
    Buffer.from(masterSecret, 'hex'),
    Buffer.from(clientRandom, 'hex'),
    serverRandomOf(server.output()),
    40,
    OTM_LABEL,
    OWNER_ID,
    DEVICE_ID,
  );
  assert.equal(key.toString('hex'), expected.toString('hex'));
});
