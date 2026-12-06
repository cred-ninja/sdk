import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { canonicalJson } from '@credninja/attenuation';
import { createHash, createPublicKey, generateKeyPairSync, verify as verifySignature } from 'node:crypto';
import {
  CRED_PROTOCOL_VERSION_UNSUPPORTED_ERROR,
  Cred,
  CredError,
  ConsentRequiredError,
  generateAgentIdentity,
} from '../index';

const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

function mockResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  const normalizedHeaders = new Map(
    Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value]),
  );

  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: vi.fn((name: string) => normalizedHeaders.get(name.toLowerCase()) ?? null),
    },
    json: vi.fn().mockResolvedValue(body),
  };
}

const TOKEN = 'cred_at_test_token';
const BASE_URL = 'https://cred.example.com';

let cred: Cred;

beforeEach(() => {
  vi.resetAllMocks();
  cred = new Cred({ agentToken: TOKEN, baseUrl: BASE_URL });
});

afterEach(() => {
  vi.useRealTimers();
});

function generateTofuKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer;
  const publicKeyBytes = spki.slice(-32);

  return {
    fingerprint: createHash('sha256').update(publicKeyBytes.toString('hex')).digest('hex'),
    privateKeyBytes: new Uint8Array(pkcs8.slice(-32)),
    publicKey,
  };
}

describe('Cred constructor', () => {
  it('throws CredError when agentToken is missing', () => {
    expect(() => new Cred({ agentToken: '', baseUrl: BASE_URL })).toThrow(CredError);
  });

  it('throws CredError when baseUrl is missing', () => {
    expect(() => new Cred({ agentToken: TOKEN } as any)).toThrow('baseUrl is required');
  });

  it('allows HTTP for localhost', () => {
    const local = new Cred({ agentToken: TOKEN, baseUrl: 'http://localhost:3456' });
    expect(local).toBeInstanceOf(Cred);
  });

  it.each(['http://127.0.0.1:3456', 'http://[::1]:3456'])('allows HTTP for loopback %s', (baseUrl) => {
    expect(new Cred({ agentToken: TOKEN, baseUrl })).toBeInstanceOf(Cred);
  });

  it('rejects HTTP for non-localhost', () => {
    expect(() => new Cred({ agentToken: TOKEN, baseUrl: 'http://remote.example.com' })).toThrow('HTTPS');
  });

  it('accepts custom baseUrl and strips trailing slash', async () => {
    const custom = new Cred({ agentToken: TOKEN, baseUrl: 'https://custom.cred.ninja:3001/' });
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'at', token_type: 'Bearer', service: 'google',
      scopes: [], delegation_id: 'del_1',
    }));
    await custom.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' });
    expect(mockFetch).toHaveBeenCalledWith(
      'https://custom.cred.ninja:3001/api/v1/delegate',
      expect.any(Object),
    );
  });
});

describe('Cred problem details', () => {
  it.each([
    ['https://cred.example/problems/unsupported-version/', 'unsupported-version'],
    ['https://cred.example/problems#signatures/invalid-proof/', 'invalid-proof'],
    ['https://cred.example/problems#', 'unknown'],
  ])('maps %s to %s', async (type, code) => {
    mockFetch.mockResolvedValue(mockResponse(400, { type, detail: 'Request refused' }));
    await expect(cred.getAuditLog({ userId: 'fixture-user' })).rejects.toMatchObject({
      code,
      message: 'Request refused',
      statusCode: 400,
    });
  });
});

describe('Cred — token isolation in errors', () => {
  const SECRET = 'cred_at_super_secret_value_do_not_leak_42';
  const SECRET_PREFIX = SECRET.slice(0, 20);

  function expectNoLeak(text: string): void {
    expect(text).not.toContain(SECRET);
    expect(text).not.toContain(SECRET_PREFIX);
  }

  function thrownBy(fn: () => unknown): unknown {
    try {
      fn();
    } catch (err) {
      return err;
    }
    throw new Error('expected the call to throw');
  }

  async function rejectionOf(promise: Promise<unknown>): Promise<unknown> {
    try {
      await promise;
    } catch (err) {
      return err;
    }
    throw new Error('expected the call to reject');
  }

  it('does not leak agent token in HTTPS-rejection error', () => {
    const err = thrownBy(() => new Cred({ agentToken: SECRET, baseUrl: 'http://remote.example.com' }));
    expect(err).toBeInstanceOf(CredError);
    const e = err as CredError;
    expectNoLeak(e.message);
    expectNoLeak(JSON.stringify(e));
    expectNoLeak(e.stack ?? '');
  });

  it('does not leak agent token in invalid-URL error', () => {
    const err = thrownBy(() => new Cred({ agentToken: SECRET, baseUrl: 'not a url' }));
    expect(err).toBeInstanceOf(CredError);
    const e = err as CredError;
    expectNoLeak(e.message);
    expectNoLeak(JSON.stringify(e));
  });

  it('does not leak agent token in API error response', async () => {
    const client = new Cred({ agentToken: SECRET, baseUrl: BASE_URL });
    mockFetch.mockResolvedValue(mockResponse(500, {
      error: 'server_error',
      message: 'something blew up',
    }));
    const err = await rejectionOf(
      client.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' }),
    );
    expect(err).toBeInstanceOf(CredError);
    const e = err as CredError;
    expectNoLeak(e.message);
    expectNoLeak(JSON.stringify(e));
    expectNoLeak(e.stack ?? '');
  });

  it('does not leak agent token in network-failure error', async () => {
    const client = new Cred({ agentToken: SECRET, baseUrl: BASE_URL });
    mockFetch.mockRejectedValue(new Error('ECONNREFUSED upstream'));
    const err = await rejectionOf(
      client.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' }),
    );
    expect(err).toBeInstanceOf(Error);
    expectNoLeak((err as Error).message);
    expectNoLeak((err as Error).stack ?? '');
  });
});

describe('Cred.delegate()', () => {
  it('returns DelegationResult on 200', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'ya29.mock',
      token_type: 'Bearer',
      expires_in: 3600,
      service: 'google',
      scopes: ['calendar.readonly'],
      delegation_id: 'del_abc',
    }));

    const result = await cred.delegate({
      service: 'google',
      userId: 'user_1',
      appClientId: 'app_1',
      scopes: ['calendar.readonly'],
    });

    expect(result.accessToken).toBe('ya29.mock');
    expect(result.tokenType).toBe('Bearer');
    expect(result.expiresIn).toBe(3600);
    expect(result.expiresAt).toBeInstanceOf(Date);
    expect(result.expiresAt.getTime()).toBeGreaterThan(Date.now());
    expect(result.delegationId).toBe('del_abc');
    expect(result.scopes).toContain('calendar.readonly');
  });

  it('sends Authorization header with agent token', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'at', token_type: 'Bearer', service: 'google',
      scopes: [], delegation_id: 'del_1',
    }));
    await cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' });
    const [, init] = mockFetch.mock.calls[0];
    expect(init.headers['Authorization']).toBe(`Bearer ${TOKEN}`);
    expect(init.headers.DPoP).toBeUndefined();
    expect(JSON.parse(init.body)).not.toHaveProperty('client_assertion');
  });

  it('advertises the Cred-Protocol-Version header on requests', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'at', token_type: 'Bearer', service: 'google',
      scopes: [], delegation_id: 'del_1',
    }));
    await cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' });
    const [, init] = mockFetch.mock.calls[0];
    expect(init.headers['Cred-Protocol-Version']).toBe('0.1.0');
  });

  it('rejects unsupported server-selected protocol versions', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'at', token_type: 'Bearer', service: 'google',
      scopes: [], delegation_id: 'del_1',
    }, {
      'Cred-Protocol-Version': '0.2.0',
    }));

    await expect(
      cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' }),
    ).rejects.toMatchObject({
      code: CRED_PROTOCOL_VERSION_UNSUPPORTED_ERROR,
      statusCode: 200,
    });
  });

  it('throws ConsentRequiredError on 403 consent_required', async () => {
    mockFetch.mockResolvedValue(mockResponse(403, {
      error: 'consent_required',
      message: 'User has not consented',
      consent_url: 'https://cred.example.com/connect/google?user_id=u1&app_client_id=app1',
    }));

    await expect(
      cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' }),
    ).rejects.toThrow(ConsentRequiredError);

    try {
      await cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' });
    } catch (err) {
      expect(err).toBeInstanceOf(ConsentRequiredError);
      expect((err as ConsentRequiredError).consentUrl).toContain('/connect/google');
    }
  });

  it('throws CredError on 403 scope_escalation_denied', async () => {
    mockFetch.mockResolvedValue(mockResponse(403, {
      error: 'scope_escalation_denied',
      message: 'Requested scopes exceed user consent',
    }));

    await expect(
      cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1', scopes: ['gmail.send'] }),
    ).rejects.toThrow(CredError);
  });

  it('throws CredError on 401 unauthorized', async () => {
    mockFetch.mockResolvedValue(mockResponse(401, { error: 'Invalid or expired agent token' }));
    await expect(
      cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' }),
    ).rejects.toThrow(CredError);
  });

  it('defaults expiresIn to 900 when API omits expires_in', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'at', token_type: 'Bearer', service: 'google',
      scopes: [], delegation_id: 'del_1',
    }));
    const result = await cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' });
    expect(result.expiresIn).toBe(900);
    expect(result.expiresAt).toBeInstanceOf(Date);
  });

  it('omits scopes from body when not provided', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'at', token_type: 'Bearer', service: 'google',
      scopes: ['calendar.readonly'], delegation_id: 'del_1',
    }));
    await cred.delegate({ service: 'google', userId: 'u1', appClientId: 'app1' });
    const [, init] = mockFetch.mock.calls[0];
    const body = JSON.parse(init.body);
    expect(body).not.toHaveProperty('scopes');
  });
});

describe('Cred.delegateHandle() and use()', () => {
  it('requests a brokered handle without an access token', async () => {
    const agent = await generateAgentIdentity();
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'dt.jwt.token',
      token_type: 'DPoP',
      cnf: { jkt: 'jkt_1' },
      expires_in: 900,
      service: 'google',
      user_id: 'user_1',
      scopes: ['calendar.readonly'],
      delegation_id: 'del_handle',
    }));

    const result = await cred.delegateHandle({
      service: 'google',
      userId: 'user_1',
      appClientId: 'app_1',
      scopes: ['calendar.readonly'],
      agentIdentity: agent,
    });

    expect(result.tokenType).toBe('DPoP');
    expect(result.token).toBe('dt.jwt.token');
    expect(result.jkt).toBe('jkt_1');
    expect(result.delegationId).toBe('del_handle');
    expect(result.userId).toBe('user_1');
    const [, init] = mockFetch.mock.calls[0];
    expect(JSON.parse(init.body)).toMatchObject({
      service: 'google',
      user_id: 'user_1',
      appClientId: 'app_1',
      token_format: 'handle',
      agent_did: agent.did,
    });
    expect(init.headers.DPoP).toBeTruthy();
  });

  it.each(['handle', 'raw'] as const)('signs fresh %s root assertions when given a signing identity', async (format) => {
    const agent = await generateAgentIdentity();
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'token.fixture', token_type: format === 'handle' ? 'DPoP' : 'Bearer',
      cnf: { jkt: 'jkt_1' }, expires_in: 900, service: 'google', user_id: 'alice', scopes: [], delegation_id: 'del_1',
    }));
    const params = { service: 'google', userId: 'alice', appClientId: 'app1', agentIdentity: agent };
    const delegate = () => format === 'handle' ? cred.delegateHandle(params) : cred.delegate(params);
    await delegate();
    await delegate();
    const key = createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(agent.publicKey)]),
      format: 'der', type: 'spki',
    });
    const jtis = mockFetch.mock.calls.map(([url, init]) => {
      const body = JSON.parse(init.body);
      expect(body).toMatchObject({
        agent_did: agent.did, token_format: format,
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      });
      expect(url).toBe(`${BASE_URL}/api/v1/delegate`);
      expect(init.headers.Authorization).toBe(`Bearer ${TOKEN}`);
      for (const token of [body.client_assertion, init.headers.DPoP]) {
        const [header, payload, signature] = token.split('.');
        expect(verifySignature(null, Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, 'base64url'))).toBe(true);
      }
      const assertion = JSON.parse(Buffer.from(body.client_assertion.split('.')[1], 'base64url').toString('utf8'));
      const dpop = JSON.parse(Buffer.from(init.headers.DPoP.split('.')[1], 'base64url').toString('utf8'));
      expect(assertion).toMatchObject({ iss: agent.did, sub: agent.did, aud: url, jti: expect.any(String) });
      expect(assertion.exp - assertion.iat).toBe(120);
      expect(dpop).toMatchObject({ htm: 'POST', htu: url });
      expect(dpop.jti).not.toBe(assertion.jti);
      return assertion.jti;
    });
    expect(jtis[0]).not.toBe(jtis[1]);
  });

  it('authorizes a hop as a grant, and redeems it as the receiving agent (RFC 8693)', async () => {
    const [delegator, child] = [await generateAgentIdentity(), await generateAgentIdentity()];
    mockFetch.mockResolvedValueOnce(mockResponse(200, {
      delegation_grant: 'grant_1', delegation_id: 'del_child', agent_did: child.did, expires_in: 60,
      chain_depth: 1, parent_delegation_id: 'del_root', scopes: ['openid'],
    }));
    const grant = await cred.subDelegateGrant({
      parentReceipt: 'receipt', service: 'google', userId: 'user_1', appClientId: 'app_1',
      agentDid: child.did, scopes: ['openid'], delegatorIdentity: delegator,
    });
    expect(grant).toMatchObject({ delegationGrant: 'grant_1', delegationId: 'del_child', agentDid: child.did });
    const [authUrl, authInit] = mockFetch.mock.calls[0];
    expect(authUrl).toBe(`${BASE_URL}/api/v1/subdelegate`);
    const authBody = JSON.parse(authInit.body);
    expect(authBody).toMatchObject({ exchange: 'grant', agent_did: child.did, parent_receipt: 'receipt' });
    expect(JSON.parse(Buffer.from(authBody.actor_token.split('.')[1], 'base64url').toString('utf8')))
      .toMatchObject({ iss: delegator.did, aud: `${BASE_URL}/api/v1/subdelegate` });

    mockFetch.mockResolvedValueOnce(mockResponse(200, {
      access_token: 'dt.child', token_type: 'DPoP', cnf: { jkt: 'jkt_child' }, expires_in: 60, service: 'google',
      user_id: 'user_1', scopes: ['openid'], delegation_id: 'del_child', receipt: 'r', chain_depth: 1, parent_delegation_id: 'del_root',
    }));
    const redeemed = await cred.redeemDelegationGrant({ delegationGrant: 'grant_1', agentIdentity: child });
    expect(redeemed).toMatchObject({ tokenType: 'DPoP', token: 'dt.child', jkt: 'jkt_child', chainDepth: 1, parentDelegationId: 'del_root' });
    const [redeemUrl, redeemInit] = mockFetch.mock.calls[1];
    expect(redeemUrl).toBe(`${BASE_URL}/api/v1/token`);
    expect(redeemInit.headers.Authorization).toBe(`Bearer ${TOKEN}`);
    const redeemBody = JSON.parse(redeemInit.body);
    expect(redeemBody).toMatchObject({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: 'grant_1',
      actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
    });
    expect(JSON.parse(Buffer.from(redeemBody.actor_token.split('.')[1], 'base64url').toString('utf8')))
      .toMatchObject({ iss: child.did, sub: child.did, aud: redeemUrl });
    const [header, claims, signature] = redeemInit.headers.DPoP.split('.');
    const jwk = { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(child.publicKey).toString('base64url') };
    expect(JSON.parse(Buffer.from(header, 'base64url').toString('utf8'))).toMatchObject({ typ: 'dpop+jwt', alg: 'EdDSA', jwk });
    expect(JSON.parse(Buffer.from(claims, 'base64url').toString('utf8'))).toMatchObject({ htm: 'POST', htu: redeemUrl });
    expect(verifySignature(null, Buffer.from(`${header}.${claims}`), createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(signature, 'base64url'))).toBe(true);
  });

  it('sends requested capabilities as authorization_details', async () => {
    const agent = await generateAgentIdentity();
    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'dt', token_type: 'DPoP', cnf: { jkt: 'j' }, expires_in: 900, service: 'github', user_id: 'u', scopes: ['repo'], delegation_id: 'd',
    }));
    const authorizationDetails = [{ type: 'cred_delegation' as const, provider: 'github', operations: ['github.issues.create'], resources: ['repo:acme/app'] }];
    await cred.delegateHandle({ service: 'github', userId: 'u', appClientId: 'app', agentIdentity: agent, authorizationDetails });
    expect(JSON.parse(mockFetch.mock.calls[0][1].body).authorization_details).toEqual(authorizationDetails);
  });

  it('refuses to request a Delegation Token without the agent identity it is bound to', async () => {
    await expect(cred.delegateHandle({ service: 'google', userId: 'user_1', appClientId: 'app_1' }))
      .rejects.toMatchObject({ code: 'invalid_config' });
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('uses a brokered handle through the server', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      status: 200,
      ok: true,
      contentType: 'application/json',
      body: { items: [] },
    }));

    const agent = await generateAgentIdentity();
    const result = await cred.use({
      token: 'dt.jwt.token',
      agentIdentity: agent,
      url: 'https://www.googleapis.com/calendar/v3/calendars/primary/events',
      method: 'GET',
      extraHeaders: { 'X-Test': '1' },
    });

    expect(result.ok).toBe(true);
    expect(result.body).toEqual({ items: [] });
    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toBe(`${BASE_URL}/api/v1/use`);
    expect(init.headers.Authorization).toBe('DPoP dt.jwt.token');
    const sent = JSON.parse(init.body);
    expect(sent).toEqual({
      url: 'https://www.googleapis.com/calendar/v3/calendars/primary/events',
      method: 'GET',
      extra_headers: { 'X-Test': '1' },
    });
    const claims = JSON.parse(Buffer.from(String(init.headers.DPoP).split('.')[1]!, 'base64url').toString('utf8'));
    expect(claims.ath).toBe(createHash('sha256').update('dt.jwt.token', 'ascii').digest('base64url'));
  });

  it('binds the DPoP proof to exactly the body it sends, including values JSON converts', async () => {
    const agent = await generateAgentIdentity();
    mockFetch.mockResolvedValue(mockResponse(200, { status: 200, ok: true, contentType: 'application/json', body: {} }));
    await cred.use({
      token: 'dt.jwt.token',
      url: 'https://www.googleapis.com/calendar/v3/calendars/primary/events',
      method: 'POST',
      body: { start: new Date('2026-11-01T10:00:00Z') as unknown as string, skip: undefined },
      agentIdentity: agent,
    });
    const [, init] = mockFetch.mock.calls[0];
    const sent = JSON.parse(init.body);
    expect(sent.body).toEqual({ start: '2026-11-01T10:00:00.000Z' });
    const claims = JSON.parse(Buffer.from(String(init.headers.DPoP).split('.')[1]!, 'base64url').toString('utf8'));
    expect(claims.cred_req).toBe(createHash('sha256').update(canonicalJson(sent), 'utf8').digest('base64url'));
  });

  it('retries one resource challenge with a fresh proof and the same signed body', async () => {
    const nonce = 'fixture.nonce';
    const challenge = () => mockResponse(401, { error: 'use_dpop_nonce' }, {
      'WWW-Authenticate': 'DPoP realm="fixture, broker", Error="use_dpop_nonce", algs="EdDSA"',
      'DPoP-Nonce': nonce,
    });
    mockFetch.mockResolvedValueOnce(challenge()).mockResolvedValueOnce(challenge());
    const token = 'dt.jwt.token';
    const url = 'https://www.googleapis.com/calendar/v3/calendars/primary/events';
    const agentIdentity = await generateAgentIdentity();
    await expect(cred.use({ token, url, method: 'POST', body: { summary: 'Fixture' }, agentIdentity }))
      .rejects.toMatchObject({ code: 'use_dpop_nonce', statusCode: 401 });

    expect(mockFetch).toHaveBeenCalledTimes(2);
    const [[firstUrl, first], [retryUrl, retry]] = mockFetch.mock.calls;
    expect(retryUrl).toBe(firstUrl);
    expect(retry.body).toBe(first.body);
    expect(retry.headers.Authorization).toBe(first.headers.Authorization);
    expect(retry.redirect).toBe('manual');
    const claims = (proof: string) => JSON.parse(Buffer.from(proof.split('.')[1]!, 'base64url').toString('utf8'));
    const original = claims(first.headers.DPoP);
    const challenged = claims(retry.headers.DPoP);
    expect(original.nonce).toBeUndefined();
    expect(challenged).toEqual({
      ...original,
      iat: expect.any(Number),
      jti: expect.any(String),
      nonce,
    });
    expect(challenged.jti).not.toBe(original.jti);
  });

  it.each([
    ['Bearer error="use_dpop_nonce"', 'fixture.nonce'],
    ['DPoP error="invalid_dpop_proof"', 'fixture.nonce'],
    ['DPoP error_description="use_dpop_nonce"', 'fixture.nonce'],
    ['DPoP error="use_dpop_nonce"', 'fixture.nonce, duplicate.nonce'],
    ['DPoP error="use_dpop_nonce"', ''],
  ])('does not retry a 401 with challenge %s and nonce %j', async (challenge, nonce) => {
    mockFetch.mockResolvedValue(mockResponse(401, { error: 'invalid_dpop_proof' }, {
      'WWW-Authenticate': challenge,
      'DPoP-Nonce': nonce,
    }));
    await expect(cred.use({
      token: 'dt.jwt.token', url: 'https://api.example.com/items', method: 'POST',
      body: {}, agentIdentity: await generateAgentIdentity(),
    })).rejects.toMatchObject({ code: 'invalid_dpop_proof', statusCode: 401 });
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it('signs brokered server requests when Web Bot Auth is configured', async () => {
    const { privateKey } = generateKeyPairSync('ed25519');
    const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer;
    const signedCred = new Cred({
      agentToken: TOKEN,
      baseUrl: BASE_URL,
      webBotAuth: {
        privateKeyHex: pkcs8.slice(-32).toString('hex'),
        signatureAgent: 'https://agent.example.com/.well-known/http-message-signatures-directory',
        ttlSeconds: 30,
      },
    });
    mockFetch.mockResolvedValue(mockResponse(200, {
      status: 200,
      ok: true,
      contentType: 'application/json',
      body: { items: [] },
    }));

    await signedCred.use({
      token: 'dt.jwt.token',
      agentIdentity: await generateAgentIdentity(),
      url: 'https://www.googleapis.com/calendar/v3/calendars/primary/events',
      method: 'GET',
    });

    const [, init] = mockFetch.mock.calls[0];
    expect(init.headers['Authorization']).toBe('DPoP dt.jwt.token');
    expect(init.headers['Signature-Agent']).toBe('"https://agent.example.com/.well-known/http-message-signatures-directory"');
    expect(init.headers['Signature-Input']).toContain('tag="web-bot-auth"');
    expect(init.headers['Signature']).toMatch(/^sig1=:[^:]+:$/);
  });
});

describe('Cred Web Bot Auth discovery', () => {
  it('returns the configured directory URL', () => {
    expect(cred.getWebBotAuthDirectoryUrl()).toBe(
      'https://cred.example.com/.well-known/http-message-signatures-directory',
    );
  });

  it('fetches the Web Bot Auth directory document', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      keys: [{
        kty: 'OKP',
        crv: 'Ed25519',
        x: 'test-x',
        kid: 'test-kid',
        alg: 'EdDSA',
        use: 'sig',
      }],
    }));

    const directory = await cred.getWebBotAuthDirectory();

    expect(directory.keys).toHaveLength(1);
    expect(directory.keys[0]?.kid).toBe('test-kid');
    expect(mockFetch).toHaveBeenCalledWith(
      'https://cred.example.com/.well-known/http-message-signatures-directory',
      expect.objectContaining({
        method: 'GET',
        headers: expect.objectContaining({
          Authorization: `Bearer ${TOKEN}`,
        }),
      }),
    );
  });
});

describe('Cred.tofuDelegate()', () => {
  it('constructs and posts a signed TOFU proof payload', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-03-22T12:34:56.789Z'));
    const keypair = generateTofuKeypair();

    mockFetch.mockResolvedValue(mockResponse(200, {
      access_token: 'ya29.tofu',
      token_type: 'Bearer',
      expires_in: 1200,
      service: 'google',
      scopes: ['calendar.readonly', 'gmail.readonly'],
      delegation_id: 'del_tofu_1',
    }));

    const result = await cred.tofuDelegate({
      fingerprint: keypair.fingerprint,
      privateKeyBytes: keypair.privateKeyBytes,
      service: 'google',
      userId: 'default',
      scopes: ['gmail.readonly', 'calendar.readonly'],
    });

    expect(result.accessToken).toBe('ya29.tofu');
    expect(result.expiresIn).toBe(1200);
    expect(result.delegationId).toBe('del_tofu_1');

    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toBe(`${BASE_URL}/api/v1/delegate`);
    expect(init.method).toBe('POST');

    const body = JSON.parse(init.body);
    expect(body).toMatchObject({
      service: 'google',
      user_id: 'default',
      appClientId: 'local',
      scopes: ['calendar.readonly', 'gmail.readonly'],
      tofu_fingerprint: keypair.fingerprint,
    });

    const payloadBytes = Buffer.from(body.tofu_payload, 'base64');
    const payload = JSON.parse(payloadBytes.toString('utf8'));
    expect(payload).toEqual({
      service: 'google',
      userId: 'default',
      appClientId: 'local',
      scopes: ['calendar.readonly', 'gmail.readonly'],
      timestamp: '2026-03-22T12:34:56.789Z',
    });

    expect(
      verifySignature(null, payloadBytes, keypair.publicKey, Buffer.from(body.tofu_signature, 'base64')),
    ).toBe(true);
  });

  it('throws CredError when the server rejects the TOFU proof', async () => {
    const keypair = generateTofuKeypair();
    mockFetch.mockResolvedValue(mockResponse(403, {
      error: 'invalid_tofu_proof',
      message: 'Invalid TOFU proof',
    }));

    await expect(
      cred.tofuDelegate({
        fingerprint: keypair.fingerprint,
        privateKeyBytes: keypair.privateKeyBytes,
        service: 'google',
        userId: 'default',
      }),
    ).rejects.toThrow(CredError);
  });

  it('throws local_mode_unsupported in local mode', async () => {
    const local = new Cred({
      mode: 'local',
      vault: { passphrase: 'test-pass', path: '/tmp/test-vault.json' },
      providers: {},
    });
    const keypair = generateTofuKeypair();

    await expect(
      local.tofuDelegate({
        fingerprint: keypair.fingerprint,
        privateKeyBytes: keypair.privateKeyBytes,
        service: 'google',
        userId: 'default',
      }),
    ).rejects.toMatchObject({ code: 'local_mode_unsupported' });
  });
});

describe('Cred.getUserConnections()', () => {
  it('returns array of Connection objects', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      connections: [
        { slug: 'google', scopesGranted: ['calendar.readonly'], consentedAt: '2026-03-01T00:00:00Z', appClientId: 'app1' },
        { slug: 'github', scopesGranted: ['repo'], consentedAt: '2026-03-01T00:00:00Z', appClientId: 'app1' },
      ],
    }));

    const conns = await cred.getUserConnections('user_1');
    expect(conns).toHaveLength(2);
    expect(conns[0].slug).toBe('google');
    expect(conns[1].slug).toBe('github');
  });

  it('passes user_id and app_client_id as query params', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, { connections: [] }));
    await cred.getUserConnections('user_1', 'app1');
    const [url] = mockFetch.mock.calls[0];
    expect(url).toContain('user_id=user_1');
    expect(url).toContain('app_client_id=app1');
  });
});

describe('Cred.getConsentUrl()', () => {
  it('builds correct URL with all required params', () => {
    const url = cred.getConsentUrl({
      service: 'google',
      userId: 'user_1',
      appClientId: 'app_1',
      scopes: ['calendar.readonly', 'calendar.events'],
      redirectUri: 'https://myapp.com/callback',
    });

    expect(url).toContain(`${BASE_URL}/connect/google`);
    expect(url).toContain('user_id=user_1');
    expect(url).toContain('app_client_id=app_1');
    expect(url).toContain('scopes=calendar.readonly%2Ccalendar.events');
    expect(url).toContain('redirect_uri=');
  });

  it('does not make an HTTP call', () => {
    cred.getConsentUrl({
      service: 'google', userId: 'u1', appClientId: 'app1',
      scopes: ['calendar.readonly'], redirectUri: 'https://example.com/cb',
    });
    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe('Cred.revoke()', () => {
  it('calls DELETE and resolves on 204', async () => {
    mockFetch.mockResolvedValue({ ok: true, status: 204, json: vi.fn() });
    await expect(
      cred.revoke({ service: 'google', userId: 'user_1' }),
    ).resolves.toBeUndefined();

    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toContain('/api/v1/connections/google');
    expect(url).toContain('user_id=user_1');
    expect(init.method).toBe('DELETE');
  });

  it('includes app_client_id when provided', async () => {
    mockFetch.mockResolvedValue({ ok: true, status: 204, json: vi.fn() });
    await cred.revoke({ service: 'google', userId: 'user_1', appClientId: 'app1' });
    const [url] = mockFetch.mock.calls[0];
    expect(url).toContain('app_client_id=app1');
  });

  it('throws CredError on 404', async () => {
    mockFetch.mockResolvedValue(mockResponse(404, { error: 'No active connection found' }));
    await expect(
      cred.revoke({ service: 'google', userId: 'user_1' }),
    ).rejects.toThrow(CredError);
  });
});

describe('Cred.getAuditLog()', () => {
  it('returns audit entries on 200', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      entries: [
        {
          id: 'evt_1',
          action: 'access',
          service: 'google',
          userId: 'default',
          timestamp: '2026-03-21T00:00:00.000Z',
          metadata: { source: 'server' },
        },
      ],
    }));

    const entries = await cred.getAuditLog({ userId: 'default', service: 'google', limit: 10 });
    expect(entries).toHaveLength(1);
    expect(entries[0].action).toBe('access');
    expect(entries[0].service).toBe('google');
  });

  it('passes user_id, service, and limit as query params', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, { entries: [] }));
    await cred.getAuditLog({ userId: 'default', service: 'google', limit: 25 });
    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toContain('/api/v1/audit?');
    expect(url).toContain('user_id=default');
    expect(url).toContain('service=google');
    expect(url).toContain('limit=25');
    expect(init.method).toBe('GET');
  });
});

describe('Cred.createPermission()', () => {
  it('posts to /admin/permissions and returns the created permission', async () => {
    mockFetch.mockResolvedValue(mockResponse(201, {
      permission: {
        id: 'perm_1',
        agentId: 'agt_1',
        connectionId: 'github',
        allowedScopes: ['repo'],
        requiresApproval: false,
        delegatable: true,
        maxDelegationDepth: 1,
        createdAt: '2026-03-23T00:00:00.000Z',
        updatedAt: '2026-03-23T00:00:00.000Z',
        createdBy: 'admin',
      },
    }));

    const permission = await cred.createPermission({
      agentId: 'agt_1',
      connectionId: 'github',
      allowedScopes: ['repo'],
    });

    expect(permission.id).toBe('perm_1');
    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toContain('/admin/permissions');
    expect(init.method).toBe('POST');
  });
});

describe('Cred.getPermission()', () => {
  it('returns the permission on 200', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      permission: {
        id: 'perm_1',
        agentId: 'agt_1',
        connectionId: 'github',
        allowedScopes: ['repo'],
        requiresApproval: false,
        delegatable: true,
        maxDelegationDepth: 1,
        createdAt: '2026-03-23T00:00:00.000Z',
        updatedAt: '2026-03-23T00:00:00.000Z',
        createdBy: 'admin',
      },
    }));

    const permission = await cred.getPermission('agt_1', 'github');
    expect(permission?.id).toBe('perm_1');
    const [url] = mockFetch.mock.calls[0];
    expect(url).toContain('agent_id=agt_1');
    expect(url).toContain('connection_id=github');
  });

  it('returns null on 404', async () => {
    mockFetch.mockResolvedValue(mockResponse(404, { error: 'Permission not found' }));
    const permission = await cred.getPermission('agt_1', 'github');
    expect(permission).toBeNull();
  });
});

describe('Cred.listPermissions()', () => {
  it('returns the list of permissions for an agent', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      permissions: [
        {
          id: 'perm_1',
          agentId: 'agt_1',
          connectionId: 'github',
          allowedScopes: ['repo'],
          requiresApproval: false,
          delegatable: true,
          maxDelegationDepth: 1,
          createdAt: '2026-03-23T00:00:00.000Z',
          updatedAt: '2026-03-23T00:00:00.000Z',
          createdBy: 'admin',
        },
      ],
    }));

    const permissions = await cred.listPermissions('agt_1');
    expect(permissions).toHaveLength(1);
    const [url] = mockFetch.mock.calls[0];
    expect(url).toContain('agent_id=agt_1');
  });
});

describe('Cred.updatePermission()', () => {
  it('sends a PATCH to /admin/permissions/:id and returns the updated permission', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      permission: {
        id: 'perm_1',
        agentId: 'agt_1',
        connectionId: 'github',
        allowedScopes: ['repo', 'issues'],
        requiresApproval: false,
        delegatable: true,
        maxDelegationDepth: 1,
        createdAt: '2026-03-23T00:00:00.000Z',
        updatedAt: '2026-03-23T00:01:00.000Z',
        createdBy: 'admin',
      },
    }));

    const permission = await cred.updatePermission('perm_1', { allowedScopes: ['repo', 'issues'] });
    expect(permission.allowedScopes).toEqual(['repo', 'issues']);
    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toContain('/admin/permissions/perm_1');
    expect(init.method).toBe('PATCH');
    expect(JSON.parse(init.body)).toEqual({ allowedScopes: ['repo', 'issues'] });
  });
});

describe('Cred.revokePermission()', () => {
  it('sends a DELETE to /admin/permissions/:id', async () => {
    mockFetch.mockResolvedValue(mockResponse(204, {}));
    await cred.revokePermission('perm_1');
    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toContain('/admin/permissions/perm_1');
    expect(init.method).toBe('DELETE');
  });
});

describe('Cred.listWebBotAuthKeys()', () => {
  it('returns registered identities', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      keys: [
        {
          agent_id: 'agent_123',
          fingerprint: 'fp_123',
          key_id: 'kid_123',
          previous_fingerprint: 'fp_prev',
          previous_key_id: 'kid_prev',
          rotation_grace_expires_at: '2026-03-24T00:00:00.000Z',
          status: 'active',
          initial_scopes: ['calendar.readonly'],
          metadata: { source: 'import' },
          signature_agent: 'https://cred.example.com/.well-known/http-message-signatures-directory',
          created_at: '2026-03-23T00:00:00.000Z',
          updated_at: '2026-03-23T00:00:00.000Z',
          claimed_at: null,
          revoked_at: null,
        },
      ],
    }));

    const keys = await cred.listWebBotAuthKeys();
    expect(keys).toHaveLength(1);
    expect(keys[0].agentId).toBe('agent_123');
    expect(keys[0].keyId).toBe('kid_123');
    expect(keys[0].previousKeyId).toBe('kid_prev');
    expect(keys[0].signatureAgent).toContain('/.well-known/http-message-signatures-directory');
  });
});

describe('Cred.registerWebBotAuthKey()', () => {
  it('posts a base64-encoded public key and returns the created identity', async () => {
    const publicKey = new Uint8Array([1, 2, 3, 4]);
    mockFetch.mockResolvedValue(mockResponse(201, {
      agent_id: 'agent_123',
      fingerprint: 'fp_123',
      key_id: 'kid_123',
      status: 'active',
      initial_scopes: ['calendar.readonly'],
      metadata: { importedBy: 'sdk-test' },
      signature_agent: 'https://cred.example.com/.well-known/http-message-signatures-directory',
      created_at: '2026-03-23T00:00:00.000Z',
      updated_at: '2026-03-23T00:00:00.000Z',
      claimed_at: null,
      revoked_at: null,
    }));

    const key = await cred.registerWebBotAuthKey({
      publicKey,
      initialScopes: ['calendar.readonly'],
      metadata: { importedBy: 'sdk-test' },
    });

    expect(key.agentId).toBe('agent_123');
    const [, init] = mockFetch.mock.calls[0];
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body).public_key).toBe(Buffer.from(publicKey).toString('base64'));
    expect(JSON.parse(init.body).initial_scopes).toEqual(['calendar.readonly']);
  });
});

describe('Cred.rotateWebBotAuthKey()', () => {
  it('posts a rotation request and returns rotation metadata', async () => {
    mockFetch.mockResolvedValue(mockResponse(200, {
      agent_id: 'agent_123',
      fingerprint: 'fp_new',
      key_id: 'kid_new',
      previous_key_id: 'kid_old',
      status: 'active',
      initial_scopes: ['calendar.readonly'],
      metadata: {},
      signature_agent: 'https://cred.example.com/.well-known/http-message-signatures-directory',
      created_at: '2026-03-23T00:00:00.000Z',
      updated_at: '2026-03-23T01:00:00.000Z',
      claimed_at: null,
      revoked_at: null,
      previous_fingerprint: 'fp_old',
      grace_expires_at: '2026-03-24T01:00:00.000Z',
    }));

    const rotated = await cred.rotateWebBotAuthKey({
      agentId: 'agent_123',
      publicKey: 'AQIDBA==',
      gracePeriodHours: 24,
    });

    expect(rotated.previousFingerprint).toBe('fp_old');
    expect(rotated.previousKeyId).toBe('kid_old');
    expect(rotated.graceExpiresAt).toBe('2026-03-24T01:00:00.000Z');
    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toContain('/api/v1/web-bot-auth/keys/agent_123/rotate');
    expect(JSON.parse(init.body).grace_period_hours).toBe(24);
  });
});

describe('Error hierarchy', () => {
  it('ConsentRequiredError is instanceof CredError', () => {
    const err = new ConsentRequiredError('test', 'https://example.com');
    expect(err).toBeInstanceOf(CredError);
    expect(err).toBeInstanceOf(ConsentRequiredError);
    expect(err.code).toBe('consent_required');
    expect(err.statusCode).toBe(403);
  });

  it('CredError has correct name', () => {
    const err = new CredError('test', 'some_code', 400);
    expect(err.name).toBe('CredError');
    expect(err.message).toBe('test');
  });
});

describe('Cred local mode', () => {
  it('throws when vault.passphrase is missing', () => {
    expect(() => new Cred({
      mode: 'local',
      vault: { passphrase: '', path: '/tmp/test-vault.json' },
      providers: {},
    })).toThrow('vault.passphrase is required');
  });

  it('throws when vault.path is missing', () => {
    expect(() => new Cred({
      mode: 'local',
      vault: { passphrase: 'test', path: '' },
      providers: {},
    })).toThrow('vault.path is required');
  });

  it('constructs without error when config is valid', () => {
    const local = new Cred({
      mode: 'local',
      vault: { passphrase: 'test-pass', path: '/tmp/test-vault.json' },
      providers: { google: { clientId: 'cid', clientSecret: 'csec' } },
    });
    expect(local).toBeInstanceOf(Cred);
  });

  it('getConsentUrl throws in local mode', () => {
    const local = new Cred({
      mode: 'local',
      vault: { passphrase: 'test-pass', path: '/tmp/test-vault.json' },
      providers: {},
    });
    expect(() => local.getConsentUrl({
      service: 'google',
      userId: 'u1',
      appClientId: 'app1',
      scopes: ['cal'],
      redirectUri: 'https://example.com/cb',
    })).toThrow('not available in local mode');
  });

  it('Permission CRUD methods are cloud-mode-only and reject in local mode', async () => {
    const local = new Cred({
      mode: 'local',
      vault: { passphrase: 'test-pass', path: '/tmp/test-vault.json' },
      providers: {},
    });

    await expect(local.createPermission({
      agentId: 'agt_1',
      connectionId: 'github',
      allowedScopes: ['repo'],
    })).rejects.toMatchObject({ code: 'not_supported', statusCode: 501 });

    await expect(local.getPermission('agt_1', 'github'))
      .rejects.toMatchObject({ code: 'not_supported', statusCode: 501 });

    await expect(local.listPermissions('agt_1'))
      .rejects.toMatchObject({ code: 'not_supported', statusCode: 501 });

    await expect(local.updatePermission('perm_1', { allowedScopes: ['repo'] }))
      .rejects.toMatchObject({ code: 'not_supported', statusCode: 501 });

    await expect(local.revokePermission('perm_1'))
      .rejects.toMatchObject({ code: 'not_supported', statusCode: 501 });
  });
});

describe('subDelegate() caller identity', () => {
  it('sends an actor_token signed by the delegating agent when its identity is given', async () => {
    const { generateAgentIdentity } = await import('../identity.js');
    const delegator = await generateAgentIdentity();
    const client = new Cred({ agentToken: TOKEN, baseUrl: BASE_URL });
    mockFetch.mockResolvedValueOnce(mockResponse(200, {
      token_type: 'Delegation', service: 'google', scopes: ['openid'], delegation_id: 'del_1', receipt: 'r', chain_depth: 1, parent_delegation_id: 'del_0',
    }));
    await client.subDelegate({
      parentReceipt: 'parent', service: 'google', userId: 'u', appClientId: 'local', agentDid: 'did:key:z6MkChild', delegatorIdentity: delegator,
    });
    const body = JSON.parse(mockFetch.mock.calls.at(-1)![1].body);
    const [h, p, sig] = body.actor_token.split('.');
    const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
    expect(claims).toMatchObject({ iss: delegator.did, sub: delegator.did, aud: `${BASE_URL}/api/v1/subdelegate` });
    expect(claims.exp - claims.iat).toBeLessThanOrEqual(300);
    const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(delegator.publicKey)]);
    expect(verifySignature(null, Buffer.from(`${h}.${p}`), createPublicKey({ key: spki, format: 'der', type: 'spki' }), Buffer.from(sig, 'base64url'))).toBe(true);
  });

  it('sends no actor_token without one', async () => {
    const client = new Cred({ agentToken: TOKEN, baseUrl: BASE_URL });
    mockFetch.mockResolvedValueOnce(mockResponse(200, {
      token_type: 'Delegation', service: 'google', scopes: ['openid'], delegation_id: 'del_1', receipt: 'r', chain_depth: 1, parent_delegation_id: 'del_0',
    }));
    await client.subDelegate({ parentReceipt: 'parent', service: 'google', userId: 'u', appClientId: 'local', agentDid: 'did:key:z6MkChild' });
    expect(JSON.parse(mockFetch.mock.calls.at(-1)![1].body).actor_token).toBeUndefined();
  });
});
