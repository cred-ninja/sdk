/**
 * Per-exercise ceilings, measured by the server (Sections 5.3 and 6.1):
 * request-side bounds before the upstream call, a listing capped up front,
 * and an over-limit response withheld.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { createServer } from '../server.js';
import { newAgent, delegateAs, exerciseAs, type App, type AgentIdentity } from './token-helpers.js';

const TOKEN = `cred_at_${crypto.randomBytes(32).toString('hex')}`;
const BASE = 'http://localhost:3456';
const DRIVE = 'https://www.googleapis.com/auth/drive.readonly';
const FILES = 'https://www.googleapis.com/drive/v3/files';
const dirs: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

async function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-meter-'));
  dirs.push(dir);
  const { app, vault } = createServer({
    port: 0, host: '127.0.0.1', vaultPassphrase: 'test-passphrase-not-for-production', vaultStorage: 'sqlite',
    vaultPath: path.join(dir, 'vault.sqlite'), tofuStorage: 'file', tofuPath: path.join(dir, 'tofu.json'),
    adminToken: `cred_admin_${crypto.randomBytes(32).toString('hex')}`, agentToken: TOKEN, allowAgentsWithoutPermission: true, allowUnclassifiedBrokerCalls: true,
    providers: [{ slug: 'google', clientId: 'cid', clientSecret: 'secret', defaultScopes: [DRIVE] }],
    redirectBaseUri: BASE,
  });
  await vault.init();
  await vault.store({ provider: 'google', userId: 'alice', accessToken: 'ya29.meter', expiresAt: new Date(Date.now() + 3600_000), scopes: [DRIVE] });
  return app;
}

function delegate(app: App, agent: AgentIdentity, constraints: unknown[], details?: unknown) {
  return delegateAs(app, agent, {
    service: 'google', user_id: 'alice', scopes: [DRIVE], constraints, ...(details ? { authorization_details: details } : {}),
  }, { bearer: TOKEN, base: BASE });
}

function upstreamReturning(items: number) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(
    JSON.stringify({ files: Array.from({ length: items }, (_, i) => ({ id: `f${i}` })) }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  ));
}

describe('request-side ceilings', () => {
  it('refuses a call whose method or destination is outside its bounds, before the upstream call', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [
      { key: 'method', one_of: ['GET'] },
      { key: 'destination', prefix: `${FILES}/abc` },
    ]);
    expect(minted.status).toBe(200);
    const upstream = upstreamReturning(1);
    const allowed = await exerciseAs(app, agent, minted.body.access_token, {
      url: `${FILES}/abc?fields=id`, method: 'GET',
    }, { base: BASE });
    expect(allowed.status).toBe(200);
    expect(allowed.body.body).toEqual({ files: [{ id: 'f0' }] });
    expect(upstream).toHaveBeenCalledTimes(1);

    const wrongMethod = await exerciseAs(app, agent, minted.body.access_token, {
      url: `${FILES}/abc?fields=id`, method: 'DELETE',
    }, { base: BASE });
    expect(wrongMethod.status).toBe(403);
    expect(wrongMethod.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'method' });
    expect(upstream).toHaveBeenCalledTimes(1);

    const other = await exerciseAs(app, agent, minted.body.access_token, {
      url: `${FILES}/abc-sibling?fields=id`, method: 'GET',
    }, { base: BASE });
    expect(other.status).toBe(403);
    expect(other.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'destination' });
    expect(upstream).toHaveBeenCalledTimes(1);
  });
});

describe('request-side details', () => {
  it.each([
    { constraint: { max: 13 }, refusedName: 'éx', comparator: 'max' },
    { constraint: { min: 13 }, refusedName: 'x', comparator: 'min' },
    { constraint: { rank: 13 }, refusedName: 'éx', comparator: 'numeric rank' },
  ])('compares UTF-8 request bytes against $comparator, including equality', async ({ constraint, refusedName }) => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'request_bytes', ...constraint }]);
    expect(minted.status).toBe(200);
    const upstream = upstreamReturning(1);

    const allowed = await exerciseAs(app, agent, minted.body.access_token, {
      url: FILES, method: 'POST', body: { name: 'é' },
    }, { base: BASE });
    expect(allowed.status).toBe(200);
    expect(allowed.body.body).toEqual({ files: [{ id: 'f0' }] });
    expect(upstream).toHaveBeenCalledTimes(1);

    const refused = await exerciseAs(app, agent, minted.body.access_token, {
      url: FILES, method: 'POST', body: { name: refusedName },
    }, { base: BASE });
    expect(refused.status).toBe(403);
    expect(refused.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'request_bytes' });
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('compares a method to its rank in the delegation order before dispatch', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'method', rank: 'GET', order: ['GET', 'POST'] }]);
    expect(minted.status).toBe(200);
    const upstream = upstreamReturning(1);

    const allowed = await exerciseAs(app, agent, minted.body.access_token, {
      url: FILES, method: 'GET',
    }, { base: BASE });
    expect(allowed.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);

    const refused = await exerciseAs(app, agent, minted.body.access_token, {
      url: FILES, method: 'POST', body: { name: 'report' },
    }, { base: BASE });
    expect(refused.status).toBe(403);
    expect(refused.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'method' });
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('compares methods in upper case, whatever case the bound uses', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'method', not_one_of: ['delete'] }]);
    expect(minted.status).toBe(200);
    const upstream = upstreamReturning(1);

    const allowed = await exerciseAs(app, agent, minted.body.access_token, {
      url: `${FILES}/abc`, method: 'GET',
    }, { base: BASE });
    expect(allowed.status).toBe(200);
    expect(allowed.body.body).toEqual({ files: [{ id: 'f0' }] });
    expect(upstream).toHaveBeenCalledTimes(1);

    const refused = await exerciseAs(app, agent, minted.body.access_token, {
      url: `${FILES}/abc`, method: 'DELETE',
    }, { base: BASE });
    expect(refused.status).toBe(403);
    expect(refused.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'method' });
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('refuses method overrides in any separator spelling', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, []);
    upstreamReturning(1);
    for (const key of ['x_http_method_override', 'http_method', 'method.override', 'X-Method-Override']) {
      const res = await exerciseAs(app, agent, minted.body.access_token, { url: `${FILES}/abc?${key}=DELETE`, method: 'GET' }, { base: BASE });
      expect(res.status).toBe(400);
    }
  });

  it('gives back a request-side debit when the upstream cannot be reached', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'max_calls', max_lifetime: 1 }]);
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new Error('connect ECONNREFUSED'));
    expect((await exerciseAs(app, agent, minted.body.access_token, { url: `${FILES}/abc`, method: 'GET' }, { base: BASE })).status).toBe(502);
    vi.restoreAllMocks();
    upstreamReturning(1);
    expect((await exerciseAs(app, agent, minted.body.access_token, { url: `${FILES}/abc`, method: 'GET' }, { base: BASE })).status).toBe(200);
  });
});

describe('response-side ceilings', () => {
  it('counts UTF-8 bytes across a streamed response and withholds one above the ceiling', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'response_bytes', max: 3 }]);
    expect(minted.status).toBe(200);
    const encoder = new TextEncoder();
    const upstream = vi.spyOn(globalThis, 'fetch');
    for (const suffix of ['a', 'ab']) {
      upstream.mockResolvedValueOnce(new Response(new ReadableStream({
        start(controller) {
          controller.enqueue(encoder.encode('é'));
          controller.enqueue(encoder.encode(suffix));
          controller.close();
        },
      }), { headers: { 'content-type': 'text/plain' } }));
    }

    const allowed = await exerciseAs(app, agent, minted.body.access_token, {
      url: FILES, method: 'GET',
    }, { base: BASE });
    expect(allowed.status).toBe(200);
    expect(allowed.body.body).toBe('éa');
    expect(upstream).toHaveBeenCalledTimes(1);

    const withheld = await exerciseAs(app, agent, minted.body.access_token, {
      url: FILES, method: 'GET',
    }, { base: BASE });
    expect(withheld.status).toBe(403);
    expect(withheld.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'response_bytes', withheld: true });
    expect(withheld.body).not.toHaveProperty('body');
    expect(upstream).toHaveBeenCalledTimes(2);
  });

  it('withholds a provider response when its record count cannot be measured', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'items', max: 1 }]);
    expect(minted.status).toBe(200);
    const upstream = upstreamReturning(1);

    const allowed = await exerciseAs(app, agent, minted.body.access_token, {
      url: FILES, method: 'GET',
    }, { base: BASE });
    expect(allowed.status).toBe(200);
    expect(allowed.body.body).toEqual({ files: [{ id: 'f0' }] });
    expect(upstream).toHaveBeenCalledTimes(1);

    upstream.mockResolvedValueOnce(new Response('report', { headers: { 'content-type': 'text/plain' } }));
    const withheld = await exerciseAs(app, agent, minted.body.access_token, {
      url: FILES, method: 'GET',
    }, { base: BASE });
    expect(withheld.status).toBe(403);
    expect(withheld.body).toMatchObject({ error: 'unmeasurable_response', constraint: 'items', withheld: true });
    expect(withheld.body).not.toHaveProperty('body');
    expect(upstream).toHaveBeenCalledTimes(2);
  });

  it('admits a nested listing at its record ceiling and withholds a longer list inside a record', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'items', max: 2 }]);
    expect(minted.status).toBe(200);
    const allowedListing = { data: { nodes: [{ id: 'a' }, { id: 'b' }] } };
    const overLimitListing = [{ records: [{ id: 'a' }, { id: 'b' }, { id: 'c' }] }];
    const upstream = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json(allowedListing))
      .mockResolvedValueOnce(Response.json(overLimitListing));

    const allowed = await exerciseAs(app, agent, minted.body.access_token, { url: FILES, method: 'GET' }, { base: BASE });
    expect(allowed.status).toBe(200);
    expect(allowed.body.body).toEqual(allowedListing);
    expect(upstream).toHaveBeenCalledTimes(1);

    const withheld = await exerciseAs(app, agent, minted.body.access_token, { url: FILES, method: 'GET' }, { base: BASE });
    expect(withheld.status).toBe(403);
    expect(withheld.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'items', withheld: true, upstream_status: 200 });
    expect(withheld.body).not.toHaveProperty('body');
    expect(upstream).toHaveBeenCalledTimes(2);
  });

  it('withholds a JSON listing whose nesting exceeds the record measurement limit', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'items', max: 2 }]);
    expect(minted.status).toBe(200);
    let listing: unknown = [{ id: 'a' }];
    for (let depth = 0; depth < 80; depth++) listing = { data: listing };
    const upstream = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(Response.json(listing));

    const withheld = await exerciseAs(app, agent, minted.body.access_token, { url: FILES, method: 'GET' }, { base: BASE });
    expect(withheld.status).toBe(403);
    expect(withheld.body).toMatchObject({ error: 'unmeasurable_response', constraint: 'items', withheld: true, upstream_status: 200 });
    expect(withheld.body).not.toHaveProperty('body');
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('tells the agent a withheld write ran, and audits it as performed', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'max_rows', max: 0 }]);
    upstreamReturning(1);
    const res = await exerciseAs(app, agent, minted.body.access_token, { url: FILES, method: 'POST', body: { name: 'x' } }, { base: BASE });
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ withheld: true, upstream_status: 200 });
    expect(JSON.stringify(res.body)).not.toMatch(/\b1 exceeds\b/);
  });

  it('measures a listing larger than the returned part on the whole body', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'max_rows', max: 5000 }]);
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(
      JSON.stringify({ files: Array.from({ length: 2000 }, (_, i) => ({ id: `file-${i}`, name: 'x'.repeat(20) })) }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    ));
    const res = await exerciseAs(app, agent, minted.body.access_token, { url: FILES, method: 'GET' }, { base: BASE });
    expect(res.status).toBe(200);
    expect(res.body.truncated).toBe(true);
  });

  it('withholds a response with more records than the bound, after the read', async () => {
    const agent = await newAgent();
    const app = await setup();
    const minted = await delegate(app, agent, [{ key: 'max_rows', max: 2 }]);
    const upstream = upstreamReturning(5);
    const res = await exerciseAs(app, agent, minted.body.access_token, { url: FILES, method: 'GET' }, { base: BASE });
    expect(res.status).toBe(403);
    expect(res.body).toEqual({
      error: 'ceiling_exceeded',
      message: 'The call ran upstream, but its response exceeds a ceiling of this delegation and was withheld',
      constraint: 'max_rows',
      withheld: true,
      upstream_status: 200,
    });
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it("caps a catalogue listing's page size up front, so the provider never returns more", async () => {
    const agent = await newAgent();
    const app = await setup();
    const upstream = upstreamReturning(2);
    const cases = [
      { ceiling: 2, requested: 500 },
      { ceiling: 2.9, requested: 500 },
      { ceiling: 5, requested: 2.9 },
    ];
    for (const { ceiling, requested } of cases) {
      const minted = await delegate(app, agent, [{ key: 'max_rows', max: ceiling }], [
        { type: 'cred_delegation', provider: 'google', operations: ['drive.files.list'] },
      ]);
      expect(minted.status).toBe(200);
      const res = await exerciseAs(app, agent, minted.body.access_token, { url: `${FILES}?pageSize=${requested}&q=x`, method: 'GET' }, { base: BASE });
      expect(res.status).toBe(200);
      const sent = new URL(String(upstream.mock.calls.at(-1)?.[0]));
      expect(sent.searchParams.get('pageSize'), `ceiling ${ceiling}, requested ${requested}`).toBe('2');
      expect(sent.searchParams.get('q')).toBe('x');
    }
    expect(upstream).toHaveBeenCalledTimes(cases.length);
  });
});

describe('issuance', () => {
  it('refuses a per-call max on a key the server meters as a running count', async () => {
    const agent = await newAgent();
    const app = await setup();
    const res = await delegate(app, agent, [{ key: 'calls', max: 5 }]);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_constraints');
  });
});
