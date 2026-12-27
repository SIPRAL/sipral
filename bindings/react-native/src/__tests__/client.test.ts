// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Sipral, {SipralCall, SipralClient, SipralError} from '../index';
import type {
  CallEndedEvent,
  ChallengeDeclinedEvent,
  IncomingCallEvent,
  MessagesWaitingEvent,
  NetworkTestEvent,
  RegistrationChangedEvent,
  TokenRequiredEvent,
} from '../index';
import {FakeNative} from './support/fakeNative';
import {asked} from './support/reactNative';

let open: SipralClient[] = [];

async function opened(native = new FakeNative()): Promise<{client: SipralClient; native: FakeNative}> {
  const client = await Sipral.open({bindHost: '192.0.2.10'}, native);
  open.push(client);
  return {client, native};
}

afterEach(async () => {
  for (const client of open) {
    await client.close();
  }
  open = [];
});

async function refusal(promise: Promise<unknown>): Promise<SipralError> {
  try {
    await promise;
  } catch (failure) {
    expect(failure).toBeInstanceOf(SipralError);
    return failure as SipralError;
  }
  throw new Error('expected a rejection');
}

async function confirmedCall(): Promise<{client: SipralClient; native: FakeNative; call: SipralCall}> {
  const {client, native} = await opened();
  const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
  const call = await client.placeCall(account, 'sip:bob@example.com');
  native.emit({kind: 'callConfirmed', call: call.id, callState: 'confirmed', statusCode: 200});
  return {client, native, call};
}

describe('opening', () => {
  it('listens before it opens, so an event raised while opening arrives', async () => {
    const native = new FakeNative();
    const seen: string[] = [];
    native.during.open = () => native.emit({kind: 'incomingCall', call: '7', fromUri: 'sip:carol@example.com'});
    const client = await Sipral.open({bindHost: '192.0.2.10'}, native);
    open.push(client);
    expect(client.callList.map((call) => [call.id, call.direction, call.remote])).toEqual([
      ['7', 'incoming', 'sip:carol@example.com'],
    ]);
    client.on('event', (event) => seen.push(event.kind));
    expect(native.listeners).toBe(1);
    expect(client.bindAddress).toBe('192.0.2.10:5060');
    expect(native.calls[0]).toEqual({
      method: 'open',
      args: [
        {
          bindHost: '192.0.2.10',
          bindPort: undefined,
          userAgent: undefined,
          codecs: undefined,
          signalling: 'udp',
          signallingServer: undefined,
          stunServer: undefined,
          manualAudio: false,
          srtp: undefined,
          srtpSuites: undefined,
          pathMtu: undefined,
          datagramWithoutStreamBytes: undefined,
          pseudonymSalt: undefined,
          diagnosticTrace: undefined,
          tlsPin: undefined,
        },
      ],
    });
    native.emit({kind: 'started'});
    expect(seen).toEqual(['started']);
  });

  it('passes manual activation through', async () => {
    const native = new FakeNative();
    const client = await Sipral.open({bindHost: '192.0.2.10', audioActivation: 'manual'}, native);
    open.push(client);
    expect((native.calls[0].args[0] as {manualAudio: boolean}).manualAudio).toBe(true);
  });

  it('refuses a missing address, and a stream with no server, before crossing', async () => {
    const native = new FakeNative();
    expect((await refusal(Sipral.open({bindHost: ' '}, native))).code).toBe('invalidArgument');
    expect((await refusal(Sipral.open({bindHost: '192.0.2.10', signalling: 'tls'}, native))).code).toBe(
      'invalidArgument',
    );
    expect(native.calls).toEqual([]);
  });

  it('holds one client at a time', async () => {
    const {client} = await opened();
    expect((await refusal(Sipral.open({bindHost: '192.0.2.10'}, new FakeNative()))).code).toBe('wrongState');
    await client.close();
    open = [];
    await opened();
  });

  it('turns a refused open into a SipralError and lets go of the slot', async () => {
    const native = new FakeNative();
    native.failNext('open', 'invalidArgument', 'no such address');
    const failure = await refusal(Sipral.open({bindHost: '198.51.100.1'}, native));
    expect(failure.code).toBe('invalidArgument');
    expect(failure.message).toBe('no such address');
    expect(native.listeners).toBe(0);
    await opened();
  });

  it('leaves the address to the route toward the server, and passes the 0.34 options through', async () => {
    const native = new FakeNative();
    const client = await Sipral.open(
      {
        srtp: 'bestEffort',
        srtpSuites: ['AES_CM_128_HMAC_SHA1_80', 'AEAD_AES_256_GCM'],
        pathMtu: 1500,
        datagramWithoutStreamBytes: 4000,
        pseudonymSalt: '00112233445566778899aabbccddeeff',
        diagnosticTrace: true,
        signalling: 'tls',
        signallingServer: '203.0.113.5:5061',
        tlsPin: 'SHA256 Fingerprint=A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:01:23:45:67:89:AB:CD:EF:FE:DC:BA:98:76:54:32:10',
      },
      native,
    );
    open.push(client);
    expect(native.calls[0].args[0]).toMatchObject({
      bindHost: undefined,
      srtp: 'bestEffort',
      srtpSuites: 'AES_CM_128_HMAC_SHA1_80,AEAD_AES_256_GCM',
      pathMtu: 1500,
      datagramWithoutStreamBytes: 4000,
      pseudonymSalt: '00112233445566778899aabbccddeeff',
      diagnosticTrace: true,
      // read here, and handed over as the bare digits
      tlsPin: 'a1b2c3d4e5f60718293a4b5c6d7e8f900123456789abcdeffedcba9876543210',
    });
    await client.setDiagnosticTrace(false);
    expect(native.calls[1]).toEqual({method: 'setDiagnosticTrace', args: [false]});
  });

  it('refuses a pin without TLS and a salt that is not 16 bytes of hexadecimal, before crossing', async () => {
    const native = new FakeNative();
    expect((await refusal(Sipral.open({tlsPin: 'SHA256=AB'}, native))).code).toBe('invalidArgument');
    expect((await refusal(Sipral.open({pseudonymSalt: '0011'}, native))).code).toBe('invalidArgument');
    expect((await refusal(Sipral.open({pseudonymSalt: 'not hexadecimal at all, really'}, native))).code).toBe(
      'invalidArgument',
    );
    expect(native.calls).toEqual([]);
  });

  it('passes what a held party is sent through, and refuses anything else before crossing', async () => {
    const native = new FakeNative();
    const client = await Sipral.open({bindHost: '192.0.2.10', heldAudio: 'application'}, native);
    open.push(client);
    expect(native.calls[0].args[0]).toMatchObject({heldAudio: 'application'});
    await client.close();
    open = [];
    const other = new FakeNative();
    expect((await refusal(Sipral.open({heldAudio: 'music' as 'silence'}, other))).code).toBe('invalidArgument');
    expect(other.calls).toEqual([]);
  });

  it('passes the ceilings on calls and requests through, and refuses one that is no count', async () => {
    const native = new FakeNative();
    const client = await Sipral.open({bindHost: '192.0.2.10', maxDialogs: 1000, maxServerTransactions: 3256}, native);
    open.push(client);
    expect(native.calls[0].args[0]).toMatchObject({maxDialogs: 1000, maxServerTransactions: 3256});
    await client.close();
    open = [];
    const other = new FakeNative();
    expect((await refusal(Sipral.open({maxDialogs: -1}, other))).code).toBe('invalidArgument');
    expect((await refusal(Sipral.open({maxDialogs: 1.5}, other))).code).toBe('invalidArgument');
    expect((await refusal(Sipral.open({maxServerTransactions: 2 ** 32}, other))).code).toBe('invalidArgument');
    expect(other.calls).toEqual([]);
  });

  it('looks the native module up as Sipral', () => {
    expect(asked).toEqual(['Sipral']);
  });
});

describe('accounts', () => {
  it('follows registration events on the account and on the client', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({
      aor: 'sip:alice@example.com',
      registrarAddress: '203.0.113.5:5060',
      registrar: 'sip:example.com',
      authUser: 'alice',
      authPassword: 'secret',
    });
    expect(account.id).toBe('1');
    expect(account.registrationState).toBe('idle');
    const onAccount: RegistrationChangedEvent[] = [];
    const onClient: RegistrationChangedEvent[] = [];
    account.on('registrationChanged', (event) => onAccount.push(event));
    client.on('registrationChanged', (event) => onClient.push(event));

    await account.register();
    native.emit({kind: 'registrationChanged', account: '1', registrationState: 'registering'});
    native.emit({kind: 'registrationChanged', account: '1', registrationState: 'registered', statusCode: 200});
    native.emit({kind: 'registrationChanged', account: '99', registrationState: 'registered'});

    expect(account.registrationState).toBe('registered');
    expect(onAccount.map((event) => event.state)).toEqual(['registering', 'registered']);
    expect(onClient).toEqual(onAccount);
    expect(onClient[1]).toEqual({account, state: 'registered', statusCode: 200, retryInMs: 0, failure: 'none'});
    expect(native.methods()).toEqual(['open', 'addAccount', 'register']);

    await account.unregister();
    expect(native.calls.at(-1)).toEqual({method: 'unregister', args: [account.id]});
  });

  it('resolves registerAndWait on registered and rejects it on failed', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    native.during.register = () => native.emit({kind: 'registrationChanged', account: account.id, registrationState: 'registered'});
    await account.registerAndWait();

    native.during.register = () =>
      native.emit({kind: 'registrationChanged', account: account.id, registrationState: 'failed', statusCode: 403});
    const failure = await refusal(account.registerAndWait());
    expect(failure.message).toContain('403');
  });

  it('rejects registerAndWait with what the native half refused', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    native.failNext('register', 'wrongState', 'the account has no registrar');
    expect((await refusal(account.registerAndWait())).code).toBe('wrongState');
  });

  it('refuses everything on an account once it is removed', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    await account.remove();
    expect(client.accountList).toEqual([]);
    expect((await refusal(account.register())).code).toBe('wrongState');
    expect((await refusal(client.placeCall(account, 'sip:bob@example.com'))).code).toBe('wrongState');
    expect(native.methods()).toEqual(['open', 'addAccount', 'removeAccount']);
  });

  it('crosses an account on a connection of its own with its pin read, and refuses one that cannot be', async () => {
    const {client, native} = await opened();
    await client.addAccount({
      aor: 'sip:bob@carrier.example',
      registrarAddress: '198.51.100.20:5061',
      streamProtocol: 'tls',
      tlsPin: 'SHA256 Fingerprint=' + 'AB:'.repeat(31) + 'AB',
    });
    expect(native.calls[1].args[0]).toMatchObject({streamProtocol: 'tls', tlsPin: 'ab'.repeat(32)});
    const before = native.calls.length;
    const base = {aor: 'sip:bob@carrier.example', registrarAddress: '198.51.100.20:5061'};
    expect((await refusal(client.addAccount({...base, streamProtocol: 'sctp' as 'tcp'}))).code).toBe('invalidArgument');
    expect((await refusal(client.addAccount({...base, streamProtocol: 'tcp', tlsPin: 'ab'.repeat(32)}))).code).toBe(
      'invalidArgument',
    );
    expect(native.calls).toHaveLength(before);

    await client.close();
    open = [];
    const tlsClient = await Sipral.open({signalling: 'tls', signallingServer: '198.51.100.20:5061'}, new FakeNative());
    open.push(tlsClient);
    expect((await refusal(tlsClient.addAccount({...base, streamProtocol: 'tcp'}))).code).toBe('invalidArgument');
  });

  it('crosses a WebSocket account with its resource and Host, and refuses them on another protocol', async () => {
    const {client, native} = await opened();
    await client.addAccount({
      aor: 'sip:bob@carrier.example',
      registrarAddress: '198.51.100.20:443',
      streamProtocol: 'wss',
      websocketHost: 'sip.carrier.example',
      websocketResource: '/sip?tenant=7',
    });
    expect(native.calls[1].args[0]).toMatchObject({
      streamProtocol: 'wss',
      websocketHost: 'sip.carrier.example',
      websocketResource: '/sip?tenant=7',
    });
    const before = native.calls.length;
    const base = {aor: 'sip:bob@carrier.example', registrarAddress: '198.51.100.20:5060'};
    expect((await refusal(client.addAccount({...base, streamProtocol: 'tcp', websocketResource: '/ws'}))).code).toBe(
      'invalidArgument',
    );
    expect((await refusal(client.addAccount({...base, websocketHost: 'sip.carrier.example'}))).code).toBe(
      'invalidArgument',
    );
    expect(native.calls).toHaveLength(before);
  });

  it('crosses a PBX WebRTC line, and leaves it out of an account that does not ask for one', async () => {
    const {client, native} = await opened();
    await client.addAccount({aor: 'sip:alice@pbx.example', registrarAddress: '203.0.113.5:5060', webrtc: true});
    expect(native.calls[1].args[0]).toMatchObject({webrtc: true});
    await client.addAccount({aor: 'sip:bob@pbx.example', registrarAddress: '203.0.113.5:5060'});
    expect((native.calls[2].args[0] as {webrtc?: boolean}).webrtc).toBeUndefined();
  });

  it('crosses the realms a password answers one per line, and refuses an empty one before crossing', async () => {
    const {client, native} = await opened();
    await client.addAccount({
      aor: 'sip:alice@example.com',
      registrarAddress: '203.0.113.5:5060',
      realms: ['registrar.example', 'sbc, inc.'],
    });
    expect(native.calls[1].args[0]).toMatchObject({realms: 'registrar.example\nsbc, inc.'});
    await client.addAccount({aor: 'sip:bob@example.com', registrarAddress: '203.0.113.5:5060', realms: []});
    expect((native.calls[2].args[0] as {realms?: string}).realms).toBeUndefined();
    const before = native.calls.length;
    const base = {aor: 'sip:carol@example.com', registrarAddress: '203.0.113.5:5060'};
    expect((await refusal(client.addAccount({...base, realms: ['']}))).code).toBe('invalidArgument');
    expect((await refusal(client.addAccount({...base, realms: ['a\nb']}))).code).toBe('invalidArgument');
    expect(native.calls).toHaveLength(before);
  });

  it('crosses the message rules a directive a line, refuses one the native half could not apply before crossing, and hands each message seen over', async () => {
    const {client, native} = await opened();
    await client.setMessageRules([
      {direction: 'outgoing', method: 'REGISTER', set: [{name: 'User-Agent', value: 'lab: 1'}], remove: ['X-Old']},
      {add: [{name: 'X-Lab-Hook', value: '1'}]},
    ]);
    expect(native.calls[1]).toEqual({
      method: 'setMessageRules',
      args: ['rule outgoing REGISTER\nset User-Agent:lab: 1\nremove X-Old\nrule * *\nadd X-Lab-Hook:1'],
    });
    await client.setMessageRules([]);
    expect(native.calls[2]).toEqual({method: 'setMessageRules', args: ['']});
    const before = native.calls.length;
    const refused = [
      [{direction: 'sideways' as never}],
      [{method: 'REG ISTER'}],
      [{set: [{name: 'X: Y', value: '1'}]}],
      [{remove: ['Content-Length']}],
      [{add: [{name: 'l', value: '0'}]}],
      [{add: [{name: 'X-A', value: 'a\r\nVia: b'}]}],
    ];
    for (const one of refused) {
      expect((await refusal(client.setMessageRules(one))).code).toBe('invalidArgument');
    }
    expect(native.calls).toHaveLength(before);

    await client.watchMessages(true);
    expect(native.calls.at(-1)).toEqual({method: 'watchMessages', args: [true]});
    const seen: unknown[] = [];
    client.on('message', (message) => seen.push(message));
    native.emit({kind: 'messageSeen', outgoing: true, message: 'REGISTER sip:example.com SIP/2.0\r\n\r\n', remote: '203.0.113.5:5060'});
    expect(seen).toEqual([{outgoing: true, message: 'REGISTER sip:example.com SIP/2.0\r\n\r\n', remote: '203.0.113.5:5060'}]);
  });

  it('crosses the instance and the REGISTER fields, one field per line, and refuses one that would break a line', async () => {
    const {client, native} = await opened();
    const instanceId = 'urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6';
    await client.addAccount({
      aor: 'sip:alice@example.com',
      registrarAddress: '203.0.113.5:5060',
      registrar: 'sip:example.com',
      instanceId,
      headers: [
        {name: 'X-Push-Key', value: 'k-17'},
        {name: 'X-Note', value: 'a: b'},
      ],
    });
    expect(native.calls[1].args[0]).toMatchObject({instanceId, headers: 'X-Push-Key:k-17\nX-Note:a: b'});
    await client.addAccount({aor: 'sip:bob@example.com', registrarAddress: '203.0.113.5:5060', headers: []});
    expect((native.calls[2].args[0] as {headers?: string}).headers).toBeUndefined();
    const before = native.calls.length;
    const base = {aor: 'sip:carol@example.com', registrarAddress: '203.0.113.5:5060'};
    for (const headers of [[{name: '', value: 'x'}], [{name: 'X:Y', value: 'x'}], [{name: 'X-A', value: 'x\r\nVia: y'}]]) {
      expect((await refusal(client.addAccount({...base, headers}))).code).toBe('invalidArgument');
    }
    expect(native.calls).toHaveLength(before);
  });

  it('reports a declined challenge on the account and on the client, its realms as a list', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    const onAccount: ChallengeDeclinedEvent[] = [];
    const onClient: ChallengeDeclinedEvent[] = [];
    account.on('challengeDeclined', (event) => onAccount.push(event));
    client.on('challengeDeclined', (event) => onClient.push(event));
    native.emit({
      kind: 'challengeDeclined',
      account: account.id,
      challengeRefusal: 'notTheAccountsRealm',
      challengeServer: '203.0.113.5:5060',
      challengeRealms: 'sbc.example\ncallee, inc.',
    });
    native.emit({kind: 'challengeDeclined', account: '99', challengeRefusal: 'notTheAccountsServer'});
    expect(onAccount).toEqual([
      {account, refusal: 'notTheAccountsRealm', server: '203.0.113.5:5060', realms: ['sbc.example', 'callee, inc.']},
    ]);
    expect(onClient).toEqual(onAccount);
  });

  it('reports a token asked for on the account and on the client, and hands one over', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    const onAccount: TokenRequiredEvent[] = [];
    const onClient: TokenRequiredEvent[] = [];
    account.on('tokenRequired', (event) => onAccount.push(event));
    client.on('tokenRequired', (event) => onClient.push(event));
    native.emit({
      kind: 'tokenRequired',
      account: account.id,
      tokenError: 'invalidToken',
      tokenErrorCode: 'invalid_token',
      tokenProxy: false,
      tokenServer: '203.0.113.5:5060',
      tokenRealm: 'example.com',
      tokenScope: 'sip register',
      tokenAuthzServer: 'https://as.example.com',
    });
    native.emit({kind: 'tokenRequired', account: '99'});
    expect(onAccount).toEqual([
      {
        account,
        error: 'invalidToken',
        errorCode: 'invalid_token',
        proxy: false,
        server: '203.0.113.5:5060',
        realm: 'example.com',
        scope: 'sip register',
        authzServer: 'https://as.example.com',
      },
    ]);
    expect(onClient).toEqual(onAccount);

    await account.setAccessToken('eyJ0.eyJ1.c2ln');
    await account.setAccessToken(null);
    const handed = native.calls.filter((call) => call.method === 'setAccessToken').map((call) => call.args);
    expect(handed).toEqual([
      [account.id, 'eyJ0.eyJ1.c2ln'],
      [account.id, ''],
    ]);
  });

  it('starts a network test and reports what it found', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    const found: NetworkTestEvent[] = [];
    client.on('networkTest', (event) => found.push(event));
    expect(await client.networkTest({account, timeoutMs: 5000})).toBe(4);
    expect(native.calls.filter((call) => call.method === 'networkTest').map((call) => call.args)).toEqual([
      [account.id, '', 0, 5000],
    ]);
    native.emit({
      kind: 'networkTest',
      test: 4,
      verdict: 'acceptable',
      stun: 'succeeded',
      nat: 'portChanged',
      turn: 'failed',
      server: 'answered',
      serverStatus: 200,
      serverRoundTripMs: 37,
      mapped: '203.0.113.7:41002',
    });
    expect(found).toEqual([
      {
        test: 4,
        verdict: 'acceptable',
        stun: 'succeeded',
        nat: 'portChanged',
        turn: 'failed',
        server: 'answered',
        serverStatus: 200,
        serverRoundTripMs: 37,
        echo: 'notTested',
        echoVerdict: 'unknown',
        lossPercent: 0,
        jitterMs: 0,
        roundTripMs: null,
        rFactor: 0,
        mos: 0,
        local: '',
        mapped: '203.0.113.7:41002',
      },
    ]);
  });

  it('refuses an account with no address before crossing', async () => {
    const {client, native} = await opened();
    expect((await refusal(client.addAccount({aor: '', registrarAddress: '203.0.113.5:5060'}))).code).toBe(
      'invalidArgument',
    );
    expect(native.methods()).toEqual(['open']);
  });
});

describe('a mailbox', () => {
  const line = {aor: 'sip:alice@pbx.example', registrarAddress: '203.0.113.5:5060'};

  it('crosses unsolicitedMwi, and leaves it out of an account that does not ask for it', async () => {
    const {client, native} = await opened();
    await client.addAccount({...line, unsolicitedMwi: true});
    expect(native.calls[1].args[0]).toMatchObject({unsolicitedMwi: true});
    await client.addAccount(line);
    expect((native.calls[2].args[0] as {unsolicitedMwi?: boolean}).unsolicitedMwi).toBeUndefined();
  });

  it.each(['subscriptionRetryMaxSeconds', 'registrationRetryMaxSeconds'] as const)('crosses %s, and refuses one that is not a whole number of 32 bits before crossing', async (name) => {
    const {client, native} = await opened();
    await client.addAccount({...line, [name]: 120});
    expect(native.calls[1].args[0]).toMatchObject({[name]: 120});
    await client.addAccount(line);
    expect((native.calls[2].args[0] as Record<string, unknown>)[name]).toBeUndefined();
    for (const wrong of [-1, 1.5, 0x100000000]) {
      expect((await refusal(client.addAccount({...line, [name]: wrong}))).code).toBe('invalidArgument');
    }
    expect(native.calls).toHaveLength(3);
  });

  it('is subscribed to as the account\'s own unless another is named, and refused before crossing when it cannot be', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount(line);
    const own = await account.subscribeMailbox();
    expect(native.calls[2]).toEqual({
      method: 'subscribeMailbox',
      args: [account.id, 'sip:alice@pbx.example', {expiresSeconds: undefined, destination: undefined}],
    });
    expect([own.id, own.account, own.target, own.ended]).toEqual(['2', account, 'sip:alice@pbx.example', false]);
    const other = await account.subscribeMailbox({
      target: 'sip:*97@pbx.example',
      expiresSeconds: 600,
      destination: '203.0.113.6:5060',
    });
    expect(native.calls[3].args).toEqual([account.id, 'sip:*97@pbx.example', {expiresSeconds: 600, destination: '203.0.113.6:5060'}]);
    expect(other.target).toBe('sip:*97@pbx.example');

    const before = native.calls.length;
    expect((await refusal(account.subscribeMailbox({target: ' '}))).code).toBe('invalidArgument');
    expect((await refusal(account.subscribeMailbox({expiresSeconds: -1}))).code).toBe('invalidArgument');
    expect((await refusal(account.subscribeMailbox({expiresSeconds: 1.5}))).code).toBe('invalidArgument');
    expect(native.calls).toHaveLength(before);
    native.failNext('subscribeMailbox', 'wrongState', 'the stack is shutting down');
    expect((await refusal(account.subscribeMailbox())).code).toBe('wrongState');
  });

  it('reports what a subscription brings on the account and on the client, naming the subscription', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount(line);
    const mailbox = await account.subscribeMailbox();
    const onAccount: MessagesWaitingEvent[] = [];
    const onClient: MessagesWaitingEvent[] = [];
    account.on('messagesWaiting', (event) => onAccount.push(event));
    client.on('messagesWaiting', (event) => onClient.push(event));
    native.emit({
      kind: 'messagesWaiting',
      account: account.id,
      subscription: mailbox.id,
      waiting: true,
      newMessages: 2,
      oldMessages: 5,
      urgentNewMessages: 1,
      urgentOldMessages: 0,
      messageAccount: 'sip:*97@pbx.example',
    });
    expect(onAccount).toEqual([
      {
        account,
        subscription: mailbox,
        waiting: true,
        newMessages: 2,
        oldMessages: 5,
        urgentNewMessages: 1,
        urgentOldMessages: 0,
        messageAccount: 'sip:*97@pbx.example',
      },
    ]);
    expect(onClient).toEqual(onAccount);
  });

  it('reports a mailbox told unasked with no subscription, with what the event left out as none', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({...line, unsolicitedMwi: true});
    const told: MessagesWaitingEvent[] = [];
    client.on('messagesWaiting', (event) => told.push(event));
    native.emit({kind: 'messagesWaiting', account: account.id, subscription: '', waiting: false});
    native.emit({kind: 'messagesWaiting', account: '99', subscription: '', waiting: true});
    expect(told).toEqual([
      {
        account,
        subscription: null,
        waiting: false,
        newMessages: 0,
        oldMessages: 0,
        urgentNewMessages: 0,
        urgentOldMessages: 0,
        messageAccount: '',
      },
    ]);
  });

  it('is ended once, and refuses an end once its account is removed', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount(line);
    const mailbox = await account.subscribeMailbox();
    await mailbox.end();
    expect(native.calls[3]).toEqual({method: 'endSubscription', args: [mailbox.id]});
    expect(mailbox.ended).toBe(true);
    expect((await refusal(mailbox.end())).code).toBe('wrongState');

    const second = await account.subscribeMailbox();
    native.failNext('endSubscription', 'invalidHandle', 'no subscription');
    expect((await refusal(second.end())).code).toBe('invalidHandle');
    expect(second.ended).toBe(false);
    await account.remove();
    const before = native.calls.length;
    expect((await refusal(second.end())).code).toBe('wrongState');
    expect(native.calls).toHaveLength(before);
    const told: MessagesWaitingEvent[] = [];
    client.on('messagesWaiting', (event) => told.push(event));
    native.emit({kind: 'messagesWaiting', account: account.id, subscription: second.id, waiting: true});
    expect(told).toEqual([]);
  });
});

describe('a call placed', () => {
  it('moves through progress and confirmation, and only then holds, sends digits and transfers', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    const call = await client.placeCall(account, 'sip:bob@example.com', {destination: '203.0.113.7:5060'});
    expect(native.calls[2]).toEqual({
      method: 'placeCall',
      args: ['1', 'sip:bob@example.com', {destination: '203.0.113.7:5060'}],
    });
    expect(call.direction).toBe('outgoing');
    expect(call.remote).toBe('sip:bob@example.com');
    expect(call.state).toBe('calling');

    expect((await refusal(call.hold())).code).toBe('wrongState');
    expect((await refusal(call.sendDtmf('1'))).code).toBe('wrongState');
    expect((await refusal(call.transfer('sip:carol@example.com'))).code).toBe('wrongState');
    expect((await refusal(call.answer())).code).toBe('wrongState');

    const progress: number[] = [];
    call.on('progress', (event) => progress.push(event.statusCode));
    native.emit({kind: 'callProgress', call: call.id, callState: 'ringing', statusCode: 180});
    expect(call.state).toBe('ringing');
    expect(progress).toEqual([180]);

    native.emit({kind: 'callConfirmed', call: call.id, callState: 'confirmed', statusCode: 200});
    expect(call.state).toBe('confirmed');

    await call.hold();
    native.emit({kind: 'sessionChanged', call: call.id, callState: 'confirmed', heldHere: true, heldThere: false});
    expect(call.heldHere).toBe(true);
    await call.resume();
    await call.sendDtmf('12#*A');
    await call.transfer('sip:carol@example.com');
    expect(native.calls.slice(3)).toEqual([
      {method: 'hold', args: [call.id]},
      {method: 'resume', args: [call.id]},
      {method: 'sendDtmf', args: [call.id, '12#*A']},
      {method: 'transfer', args: [call.id, 'sip:carol@example.com']},
    ]);
  });

  it('refuses digits no keypad has and a transfer with no target, before crossing', async () => {
    const {native, call} = await confirmedCall();
    const before = native.calls.length;
    expect((await refusal(call.sendDtmf('12x'))).code).toBe('invalidArgument');
    expect((await refusal(call.sendDtmf(''))).code).toBe('invalidArgument');
    expect((await refusal(call.transfer('  '))).code).toBe('invalidArgument');
    expect(native.calls.length).toBe(before);
  });

  it('is the same call when an event names it before the promise that made it resolves', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    native.during.placeCall = () => native.emit({kind: 'callConfirmed', call: '2', callState: 'confirmed'});
    const call = await client.placeCall(account, 'sip:bob@example.com');
    expect(call.id).toBe('2');
    expect(call.state).toBe('confirmed');
    expect(call.remote).toBe('sip:bob@example.com');
    expect(client.callList).toEqual([call]);
  });

  it('reports hold changes once each, on the call and on the client', async () => {
    const {client, native, call} = await confirmedCall();
    const seen: Array<[boolean, boolean]> = [];
    client.on('holdChanged', (event) => seen.push([event.heldHere, event.heldThere]));
    native.emit({kind: 'sessionChanged', call: call.id, heldHere: false, heldThere: true});
    native.emit({kind: 'sessionChanged', call: call.id, heldHere: false, heldThere: true});
    native.emit({kind: 'sessionChanged', call: call.id, heldHere: false, heldThere: false});
    expect(seen).toEqual([
      [false, true],
      [false, false],
    ]);
    expect(call.heldThere).toBe(false);
  });

  it('reports a transfer it asked for, on the call and on the client', async () => {
    const {client, native, call} = await confirmedCall();
    const onCall: string[] = [];
    const onClient: number[] = [];
    call.on('transferProgress', (event) => onCall.push(`progress ${event.statusCode}`));
    call.on('transferDone', (event) => onCall.push(`done ${event.statusCode}`));
    client.on('transferDone', (event) => onClient.push(event.statusCode));
    native.emit({kind: 'transferProgress', call: call.id, statusCode: 100});
    native.emit({kind: 'transferDone', call: call.id, statusCode: 200});
    expect(onCall).toEqual(['progress 100', 'done 200']);
    expect(onClient).toEqual([200]);
  });

  it('turns a native refusal into its status, and anything else into platform', async () => {
    const {native, call} = await confirmedCall();
    native.failNext('hold', 'wrongState', 'no media yet');
    const refused = await refusal(call.hold());
    expect(refused.code).toBe('wrongState');
    expect(refused.message).toBe('no media yet');
    native.failNext('resume', 'EUNSPECIFIED', 'socket closed');
    expect((await refusal(call.resume())).code).toBe('platform');
  });
});

describe('a call that arrives', () => {
  async function ringing(): Promise<{client: SipralClient; native: FakeNative; incoming: IncomingCallEvent}> {
    const {client, native} = await opened();
    const arrivals: IncomingCallEvent[] = [];
    client.on('incomingCall', (event) => arrivals.push(event));
    native.emit({
      kind: 'incomingCall',
      call: '42',
      account: '1',
      fromUri: 'sip:carol@example.com',
      fromDisplay: 'Carol',
      toUri: 'sip:alice@example.com',
    });
    expect(arrivals).toHaveLength(1);
    return {client, native, incoming: arrivals[0]};
  }

  it('is handed over as a call, answered once', async () => {
    const {native, incoming} = await ringing();
    const call = incoming.call;
    expect(incoming.from).toBe('sip:carol@example.com');
    expect(incoming.fromDisplay).toBe('Carol');
    expect(incoming.to).toBe('sip:alice@example.com');
    expect(call.direction).toBe('incoming');
    expect(call.state).toBe('incoming');
    expect(call.remote).toBe('sip:carol@example.com');

    await call.answer();
    expect((await refusal(call.answer())).code).toBe('wrongState');
    expect((await refusal(call.reject())).code).toBe('wrongState');
    expect(native.methods().filter((method) => method === 'answer')).toHaveLength(1);
  });

  it('rings until it is answered, and not after', async () => {
    const {native, incoming} = await ringing();
    await incoming.call.ring();
    expect(native.calls.at(-1)).toEqual({method: 'ring', args: ['42']});
    await incoming.call.answer();
    expect((await refusal(incoming.call.ring())).code).toBe('wrongState');
    expect(native.methods().filter((method) => method === 'ring')).toHaveLength(1);
  });

  it('is rejected with a final response only', async () => {
    const {native, incoming} = await ringing();
    expect((await refusal(incoming.call.reject(180))).code).toBe('invalidArgument');
    await incoming.call.reject(603);
    expect(native.calls.at(-1)).toEqual({method: 'reject', args: ['42', 603]});
  });

  it('is answered with its own codecs when asked', async () => {
    const {native, incoming} = await ringing();
    await incoming.call.answer({codecs: 'PCMA,PCMU'});
    expect(native.calls.at(-1)).toEqual({method: 'answer', args: ['42', {codecs: 'PCMA,PCMU'}]});
  });

  it('is answered with no codecs named when none are asked for', async () => {
    const {native, incoming} = await ringing();
    await incoming.call.answer();
    expect(native.calls.at(-1)).toEqual({method: 'answer', args: ['42', {}]});
  });

  it('can be answered again if the answer was refused', async () => {
    const {native, incoming} = await ringing();
    native.failNext('answer', 'notSent', 'the socket would not bind');
    expect((await refusal(incoming.call.answer())).code).toBe('notSent');
    await incoming.call.answer();
  });
});

describe('the end of a call', () => {
  it('says why, forgets the call, and refuses everything after', async () => {
    const {client, native, call} = await confirmedCall();
    const ended: CallEndedEvent[] = [];
    call.on('ended', (event) => ended.push(event));
    client.on('callEnded', (event) => ended.push(event));
    native.emit({kind: 'callEnded', call: call.id, callState: 'terminated', endReason: 'remoteHangup', statusCode: 0});
    native.emit({kind: 'callEnded', call: call.id, endReason: 'remoteHangup'});

    expect(ended).toHaveLength(2);
    expect(ended[0]).toEqual({call, reason: 'remoteHangup', statusCode: 0});
    expect(call.ended).toBe(true);
    expect(call.state).toBe('terminated');
    expect(call.endReason).toBe('remoteHangup');
    expect(client.callList).toEqual([]);

    const before = native.calls.length;
    for (const attempt of [call.hangup(), call.hold(), call.sendDtmf('1'), call.transfer('sip:x@example.com')]) {
      expect((await refusal(attempt)).code).toBe('wrongState');
    }
    expect(native.calls.length).toBe(before);
  });

  it('hangs up in any state until then', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    const call = await client.placeCall(account, 'sip:bob@example.com');
    await call.hangup();
    expect(native.calls.at(-1)).toEqual({method: 'hangup', args: [call.id]});
  });
});

describe('a transfer the far end asks for', () => {
  it('is handed over with its target, and taken as a new call', async () => {
    const {client, native, call} = await confirmedCall();
    const asked: string[] = [];
    client.on('transferRequested', (event) => asked.push(`${event.target} ${event.attended}`));
    native.emit({kind: 'transferRequested', call: call.id, target: 'sip:carol@example.com', attended: false});
    expect(asked).toEqual(['sip:carol@example.com false']);

    const placed = await call.acceptTransfer();
    expect(placed.direction).toBe('outgoing');
    expect(client.callList).toContain(placed);
    expect(native.calls.at(-1)).toEqual({method: 'acceptTransfer', args: [call.id]});
  });

  it('is refused with a final response only', async () => {
    const {native, call} = await confirmedCall();
    expect((await refusal(call.rejectTransfer(200))).code).toBe('invalidArgument');
    await call.rejectTransfer();
    expect(native.calls.at(-1)).toEqual({method: 'rejectTransfer', args: [call.id, 603]});
    await call.rejectTransfer(486);
    expect(native.calls.at(-1)).toEqual({method: 'rejectTransfer', args: [call.id, 486]});
  });
});

describe('digits and audio', () => {
  it('hands a received digit to the call and the client', async () => {
    const {client, native, call} = await confirmedCall();
    const onCall: string[] = [];
    const onClient: string[] = [];
    call.on('digit', (event) => onCall.push(event.digit));
    client.on('digitReceived', (event) => onClient.push(event.digit));
    native.emit({kind: 'digitReceived', call: call.id, digit: '5'});
    native.emit({kind: 'digitReceived', call: call.id, digit: '#'});
    expect(onCall).toEqual(['5', '#']);
    expect(onClient).toEqual(['5', '#']);
  });

  it('sets, mutes and reads one call\'s own audio, refusing a bad direction or gain before crossing', async () => {
    const {native, call} = await confirmedCall();
    await call.audio.setGain('output', 0.5);
    await call.audio.setMuted('input', true);
    expect(await call.audio.read('output')).toEqual({gain: 0.5, muted: true, level: 0});
    expect(native.calls.slice(-3)).toEqual([
      {method: 'setCallGain', args: [call.id, 'output', 0.5]},
      {method: 'setCallMuted', args: [call.id, 'input', true]},
      {method: 'callAudio', args: [call.id, 'output']},
    ]);
    const before = native.calls.length;
    expect((await refusal(call.audio.setGain('sideways' as 'input', 1))).code).toBe('invalidArgument');
    expect((await refusal(call.audio.setGain('input', -1))).code).toBe('invalidArgument');
    expect(native.calls).toHaveLength(before);
    native.failNext('setCallMuted', 'wrongState', 'the call\'s audio has not started');
    expect((await refusal(call.audio.setMuted('input', false))).code).toBe('wrongState');
  });

  it('chooses the rate of a call\'s frames, refusing one outside the four before crossing', async () => {
    const {native, call} = await confirmedCall();
    expect(await call.audio.setAppRate(24000)).toEqual({sampleRate: 24000, frameSamples: 480});
    expect(native.calls.slice(-1)).toEqual([{method: 'setAppRate', args: [call.id, 24000]}]);
    const before = native.calls.length;
    expect((await refusal(call.audio.setAppRate(44100))).code).toBe('invalidArgument');
    expect(native.calls).toHaveLength(before);
    native.failNext('setAppRate', 'wrongState', 'the library runs this call\'s audio on the devices');
    expect((await refusal(call.audio.setAppRate(0))).code).toBe('wrongState');
  });

  it('passes the echo switch through, and reads the settings back with the suites named', async () => {
    const native = new FakeNative();
    const client = await Sipral.open({bindHost: '192.0.2.10', systemEchoCancellation: false}, native);
    open.push(client);
    expect(native.calls[0].args[0]).toMatchObject({systemEchoCancellation: false});
    expect(await client.settings()).toEqual({
      transport: 'udp',
      codecCount: 4,
      frameMs: 20,
      srtpSuites: ['AES_CM_128_HMAC_SHA1_32', 'AES_CM_128_HMAC_SHA1_80'],
      pseudonymSalted: true,
      diagnosticTrace: false,
      systemEchoCancellation: false,
    });
  });

  it('activates, deactivates and mutes through the native half', async () => {
    const {client, native} = await opened();
    await client.audio.activate();
    await client.audio.setMuted(true);
    await client.audio.deactivate();
    expect(native.calls.slice(1)).toEqual([
      {method: 'activateAudio', args: []},
      {method: 'setMuted', args: [true]},
      {method: 'deactivateAudio', args: []},
    ]);
  });

  it('switches the platform\'s echo cancellation through the native half, and passes a refusal on', async () => {
    const {client, native} = await opened();
    await client.audio.setSystemEchoCancellation(false);
    expect(native.calls.slice(-1)).toEqual([{method: 'setSystemEchoCancellation', args: [false]}]);
    native.failNext('setSystemEchoCancellation', 'wrongState', 'this stack runs its audio in application mode');
    expect((await refusal(client.audio.setSystemEchoCancellation(true))).code).toBe('wrongState');
  });
});

describe('closing', () => {
  it('stops listening, refuses what comes after, and ignores late events', async () => {
    const {client, native, call} = await confirmedCall();
    const seen: string[] = [];
    client.on('event', (event) => seen.push(event.kind));
    await client.close();
    expect(native.methods().at(-1)).toBe('close');
    expect(native.listeners).toBe(0);
    expect(client.isClosed).toBe(true);
    native.emit({kind: 'callEnded', call: call.id});
    expect(seen).toEqual([]);
    expect((await refusal(call.hangup())).code).toBe('closed');
    expect((await refusal(client.audio.activate())).code).toBe('closed');
    await client.close();
    expect(native.methods().filter((method) => method === 'close')).toHaveLength(1);
  });
});

describe('video', () => {
  it('crosses with a call placed and one answered, its options beside the call\'s', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    await client.placeCall(account, 'sip:bob@example.com', {codecs: 'PCMU', video: {codecs: 'VP8', direction: 'recvOnly'}});
    expect(native.calls.at(-1)?.args[2]).toEqual({
      codecs: 'PCMU',
      video: true,
      videoCodecs: 'VP8',
      videoDirection: 'recvOnly',
    });
    native.emit({kind: 'incomingCall', call: '70'});
    const arrived = client.callList.find((call) => call.id === '70') as SipralCall;
    expect(await arrived.video.offered()).toBe(true);
    await arrived.answer({video: {}});
    expect(native.calls.at(-1)).toEqual({method: 'answer', args: ['70', {video: true}]});
    const upside = {video: {direction: 'upside' as 'recvOnly'}};
    expect((await refusal(client.placeCall(account, 'sip:bob@example.com', upside))).code).toBe('invalidArgument');
    expect(native.methods().filter((method) => method === 'placeCall')).toHaveLength(1);
  });

  it('is added, turned, read, measured and taken out of a running call', async () => {
    const {native, call} = await confirmedCall();
    await call.video.add({codecs: 'H264'});
    await call.video.direct('recvOnly');
    expect((await call.video.read()).codec).toBe('h264');
    expect((await call.video.statistics()).framesSent).toBe(1);
    await call.video.requestKeyframe();
    await call.video.adaptBitRate(900000);
    await call.video.remove();
    expect(native.calls.slice(-7)).toEqual([
      {method: 'addVideo', args: [call.id, {videoCodecs: 'H264'}]},
      {method: 'directVideo', args: [call.id, 'recvOnly']},
      {method: 'callVideo', args: [call.id]},
      {method: 'videoStatistics', args: [call.id]},
      {method: 'requestKeyframe', args: [call.id]},
      {method: 'adaptVideoBitRate', args: [call.id, 900000]},
      {method: 'removeVideo', args: [call.id]},
    ]);
    expect((await refusal(call.video.adaptBitRate(0))).code).toBe('invalidArgument');
    expect((await refusal(call.video.direct('' as 'recvOnly'))).code).toBe('invalidArgument');
    native.failNext('addVideo', 'notSupported', 'no hook');
    expect((await refusal(call.video.add())).code).toBe('notSupported');
  });

  it('says what becomes of it, on the call and on the client', async () => {
    const {client, native, call} = await confirmedCall();
    const onCall: string[] = [];
    const onClient: string[] = [];
    call.on('videoChanged', (event) => onCall.push(`${event.change} ${event.fault}`));
    client.on('videoChanged', (event) => onClient.push(`${event.call.id} ${event.change}`));
    native.emit({kind: 'videoChanged', call: call.id, videoChange: 'started'});
    native.emit({kind: 'videoChanged', call: call.id, videoChange: 'failed', videoFault: 'ice'});
    expect(onCall).toEqual(['started none', 'failed ice']);
    expect(onClient).toEqual([`${call.id} started`, `${call.id} failed`]);
  });
});

describe('a server named by a URI', () => {
  it('crosses as serverUri, and exactly one of the two names the server', async () => {
    const {client, native} = await opened();
    await client.addAccount({aor: 'sip:alice@example.com', serverUri: 'sip:pbx.example.com', keepaliveMs: 15000});
    expect(native.calls[1]).toEqual({
      method: 'addAccount',
      args: [{aor: 'sip:alice@example.com', serverUri: 'sip:pbx.example.com', keepaliveMs: 15000}],
    });
    expect((await refusal(client.addAccount({aor: 'sip:bob@example.com'}))).code).toBe('invalidArgument');
    expect(
      (
        await refusal(
          client.addAccount({aor: 'sip:bob@example.com', registrarAddress: '203.0.113.5:5060', serverUri: 'sip:a.test'}),
        )
      ).code,
    ).toBe('invalidArgument');
    expect(native.calls).toHaveLength(2);
  });

  it('says where it was located, and why not, on the client and on the account', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', serverUri: 'sip:pbx.example.com'});
    const located: string[][] = [];
    const failed: string[] = [];
    account.on('located', (event) => located.push(event.targets));
    client.on('locateFailed', (event) => failed.push(`${event.failure} ${event.retryInMs}`));
    native.emit({kind: 'located', account: account.id, targets: '192.0.2.40:5060,192.0.2.41:5060'});
    native.emit({kind: 'locateFailed', account: account.id, locateFailure: 'notFound', retryInMs: 30000});
    expect(located).toEqual([['192.0.2.40:5060', '192.0.2.41:5060']]);
    expect(failed).toEqual(['notFound 30000']);
  });

  it('names why a registration failed', async () => {
    const {client, native} = await opened();
    const account = await client.addAccount({aor: 'sip:alice@example.com', registrarAddress: '203.0.113.5:5060'});
    const seen: string[] = [];
    client.on('registrationChanged', (event) => seen.push(`${event.state} ${event.failure}`));
    native.emit({
      kind: 'registrationChanged',
      account: account.id,
      registrationState: 'failed',
      registrationFailure: 'unreachableContact',
    });
    expect(seen).toEqual(['failed unreachableContact']);
  });
});
