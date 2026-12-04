import { createPrivateKey, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exportJWK, SignJWT } from 'jose';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import { createActorToken, createDpopProof, generateAgentIdentity, type AgentIdentity } from '@credninja/sdk';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';

const BASE = 'http://localhost:3456';
const TOKEN = `cred_at_${randomBytes(32).toString('hex')}`;
const ADMIN_TOKEN = `cred_admin_${randomBytes(32).toString('hex')}`;
const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const DELEGATE = '/api/v1/delegate';
const BACKCHANNEL = '/bc-authorize';
const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

async function setup(route: string, config: Partial<ServerConfig> = {}, did?: string) {
  const agent = await generateAgentIdentity();
  const dir = mkdtempSync(join(tmpdir(), 'cred-root-assertion-'));
  dirs.push(dir);
  const { app, vault } = createServer({
    port: 0, host: '127.0.0.1', redirectBaseUri: `${BASE}/`,
    vaultStorage: 'sqlite', vaultPath: join(dir, 'vault.sqlite'), vaultPassphrase: 'root-assertion-fixture',
    tofuStorage: 'file', tofuPath: join(dir, 'tofu.json'),
    agentToken: TOKEN, adminToken: ADMIN_TOKEN,
    providers: [{ slug: 'google', clientId: 'id', clientSecret: 'secret', defaultScopes: ['openid'] }],
    ...config,
  });
  await vault.init();
  await vault.store({ provider: 'google', userId: 'alice', accessToken: 'provider-fixture', scopes: ['openid'], expiresAt: new Date(Date.now() + 3600_000) });
  const agentDid = did ?? agent.did;
  await vault.createPermission({
    agentId: agentDid, connectionId: 'google', allowedScopes: ['openid'], delegatable: false, maxDelegationDepth: 0,
    requiresApproval: route === BACKCHANNEL, approver: 'admin', createdBy: 'admin',
  });

  const body = { service: 'google', scopes: ['openid'], agent_did: agentDid, user_id: 'alice',
    ...(route === BACKCHANNEL ? { login_hint: 'alice' } : { token_format: 'handle' }) };
  const endpoint = `${BASE}${route}`;
  const post = ({ dpop = createDpopProof(agent, 'POST', endpoint), bearer = TOKEN } = {}) => (
    request(app).post(route).set('Authorization', `Bearer ${bearer}`).set('DPoP', dpop)
  );
  return { agent, body, endpoint, post };
}

function assertionFields(assertion: string) {
  return { client_assertion: assertion, client_assertion_type: ASSERTION_TYPE };
}

function p256Did(x: string, y: string): string {
  const prefix = (Buffer.from(y, 'base64url').at(-1)! & 1) === 0 ? 0x02 : 0x03;
  const point = Buffer.concat([Buffer.from([0x80, 0x24, prefix]), Buffer.from(x, 'base64url')]);
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let digits = '';
  for (let n = BigInt(`0x${point.toString('hex')}`); n > 0n; n /= 58n) {
    digits = alphabet[Number(n % 58n)] + digits;
  }
  return `did:key:z${digits}`;
}

function signedAssertion(agent: AgentIdentity, endpoint: string, claims: Record<string, unknown>) {
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(agent.privateKey)]),
    format: 'der', type: 'pkcs8',
  });
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ iss: agent.did, sub: agent.did, aud: endpoint, iat: now, exp: now + 120, jti: randomUUID(), ...claims })
    .setProtectedHeader({ typ: 'JWT', alg: 'EdDSA' }).sign(key);
}

describe.each([DELEGATE, BACKCHANNEL])('%s root assertion', (route) => {
  it('keeps requests without an assertion compatible by default and checks supplied assertions', async () => {
    const { agent, body, endpoint, post } = await setup(route);
    expect((await post().send(body)).status).toBe(200);
    expect((await post().send({ ...body, ...assertionFields('invalid') })).body.error).toBe('invalid_client');
    expect((await post().send({ ...body, client_assertion_type: ASSERTION_TYPE })).status).toBe(400);
    expect((await post().send({ ...body, client_assertion: createActorToken(agent, endpoint) })).status).toBe(400);
    expect((await post().send({ ...body, ...assertionFields(createActorToken(agent, endpoint)), client_assertion_type: 'other' })).status).toBe(400);
    const duplicate = JSON.stringify({ ...body, ...assertionFields(createActorToken(agent, endpoint)) });
    const ambiguous = await post().type('json').send(`{"client_assertion":"duplicate",${duplicate.slice(1)}`);
    expect(ambiguous.status).toBe(400);
  });

  it('requires assertions in mandatory mode and preserves both deployment auth and DPoP', async () => {
    const { agent, body, endpoint, post } = await setup(route, { requireRootAssertion: true });
    const other = await generateAgentIdentity();
    const signedBody = { ...body, ...assertionFields(createActorToken(agent, endpoint)) };
    const missing = await post().send(body);
    expect(missing.status).toBe(401);
    expect(missing.body.error).toBe('invalid_client');
    expect((await post({ bearer: 'invalid' }).send(signedBody)).status).toBe(401);
    expect((await post({ dpop: '' }).send(signedBody)).body.error).toBe('invalid_dpop_proof');
    expect((await post({ dpop: createDpopProof(other, 'POST', endpoint) }).send(signedBody)).body.error).toBe('invalid_dpop_proof');
    const authorized = await post().send(signedBody);
    expect(authorized.status).toBe(200);
    expect(authorized.body).toHaveProperty(route === DELEGATE ? 'access_token' : 'auth_req_id');
  });

  it('checks signed claims, the route audience and single use', async () => {
    const { agent, body, endpoint, post } = await setup(route, { requireRootAssertion: true });
    const other = await generateAgentIdentity();
    const now = Math.floor(Date.now() / 1000);
    const otherEndpoint = `${BASE}${route === DELEGATE ? BACKCHANNEL : DELEGATE}`;
    const jti = randomUUID();
    const refused = [
      createActorToken(other, endpoint),
      await signedAssertion(other, endpoint, { iss: agent.did, sub: agent.did }),
      ...await Promise.all([
        { aud: otherEndpoint, jti }, { aud: [endpoint, otherEndpoint] }, { iss: other.did }, { sub: other.did },
        { iat: now - 120, exp: now - 1 }, { iat: now + 90, exp: now + 120 }, { nbf: now + 90, exp: now + 120 },
        { iat: now, exp: now }, { iat: now, exp: now + 301 }, { jti: '' },
      ].map((claims) => signedAssertion(agent, endpoint, claims))),
    ];
    for (const token of refused) {
      const result = await post().send({ ...body, ...assertionFields(token) });
      expect(result.status).toBe(401);
      expect(result.body.error).toBe('invalid_client');
    }
    const valid = await signedAssertion(agent, endpoint, { jti, agent_model: 'vendor:model', agent_operator: 'https://claimed.example' });
    const signedBody = { ...body, ...assertionFields(valid) };
    const responses = await Promise.all([post().send(signedBody), post().send(signedBody)]);
    expect(responses.map((response) => response.status).sort()).toEqual([200, 401]);
    const accepted = responses.find((response) => response.status === 200);
    expect(accepted?.body).not.toHaveProperty('agent_operator');
    expect(accepted?.body).not.toHaveProperty('agent_model');
    expect(responses.find((response) => response.status === 401)?.body.error).toBe('invalid_client');
  });

  it('accepts a P-256 assertion and DPoP proof from the same key', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = await exportJWK(publicKey);
    if (!jwk.x || !jwk.y) throw new Error('P-256 fixture has no public point');
    const did = p256Did(jwk.x, jwk.y);
    const { body, endpoint, post } = await setup(route, { requireRootAssertion: true }, did);
    const dpop = await new SignJWT({ htm: 'POST', htu: endpoint, jti: randomUUID() })
      .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk }).setIssuedAt().sign(privateKey);
    const assertion = await new SignJWT({ jti: randomUUID() })
      .setProtectedHeader({ alg: 'ES256', typ: 'JWT' }).setIssuer(did).setSubject(did).setAudience(endpoint)
      .setIssuedAt().setExpirationTime('2m').sign(privateKey);
    const res = await post({ dpop }).send({ ...body, ...assertionFields(assertion) });
    expect(res.status).toBe(200);
  });
});

it('accepts a signed raw request only with its existing did:key DPoP proof', async () => {
  const { agent, body, endpoint, post } = await setup(DELEGATE, { requireRootAssertion: true, allowRawTokens: true });
  const signedBody = { ...body, token_format: 'raw', ...assertionFields(createActorToken(agent, endpoint)) };
  expect((await post({ dpop: '' }).send(signedBody)).body.error).toBe('invalid_dpop_proof');
  expect((await post().send(signedBody)).body.access_token).toBe('provider-fixture');
});
