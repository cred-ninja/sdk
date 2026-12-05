import { afterEach, beforeEach, expect, it } from 'vitest';
import request from 'supertest';
import { isConnectionId } from '@credninja/protocol';
import {
  activate, ADMIN_TOKEN, AGENT_TOKEN, Browser, callback, confirm, delegate,
  makeHarness, par, registerClient, resultOf, toProvider, type Harness,
} from './link-harness.js';

const initial = { access_token: 'fixture-access', refresh_token: 'fixture-refresh' };
const rotated = { access_token: 'fixture-access-rotated', refresh_token: 'fixture-refresh-rotated' };
const tokenUrl = 'https://api.notion.com/v1/oauth/token';
let h: Harness;

beforeEach(async () => { h = await makeHarness({ allowAgentsWithoutPermission: true }); });
afterEach(() => h.close());

function notionProvider(exchangeTokens: Record<string, unknown>) {
  const refreshTokens: unknown[] = [];
  const failures = { code: '', status: 200 };
  let refreshReply: Record<string, unknown> = rotated;
  h.fake.spy?.mockImplementation(async (url, init) => {
    if (url !== tokenUrl || typeof init?.body !== 'string') throw new Error('Unexpected provider request');
    const body = JSON.parse(init.body);
    if (body.grant_type === 'authorization_code') {
      return Response.json({
        workspace_id: 'fixture-workspace', bot_id: 'fixture-bot', workspace_name: 'Fixture workspace',
        token_type: 'bearer', ...exchangeTokens,
      });
    }
    if (body.grant_type !== 'refresh_token') throw new Error('Unexpected token grant');
    refreshTokens.push(body.refresh_token);
    if (failures.code) {
      return Response.json({ object: 'error', code: failures.code, message: 'fixture private detail' }, { status: failures.status });
    }
    return Response.json(refreshReply);
  });
  return {
    refreshTokens,
    fail(code: string, status: number) { failures.code = code; failures.status = status; },
    reply(body: Record<string, unknown>) { failures.code = ''; refreshReply = body; },
  };
}

async function activateNotion() {
  const client = await registerClient(h.app, { allow_raw_tokens: true });
  const browser = new Browser();
  const uri = await par(h.app, client, { providers: ['notion'], scopes: { notion: ['content'] }, required_scopes: {} });
  const url = await toProvider(h.app, browser, uri, { provider: 'notion', scopes: ['content'] });
  expect(url.searchParams.get('scope')).toBeNull();
  const page = await callback(h.app, browser, url, 'notion');
  const result = resultOf(await confirm(h.app, browser, page.text, ['content']));
  if (result.outcome !== 'success' || !isConnectionId(result.connection_id)) throw new Error('Notion Link flow failed');
  const id = result.connection_id;
  const response = await activate(h.app, client, id, result.code);
  expect(response.status).toBe(200);
  expect(response.body.grant.scopes).toEqual(['content']);
  const { secrets } = h.server.link!.context;
  return {
    id,
    stored: () => secrets.get(id),
    status: () => request(h.app).get(`/link/v1/connections/${id}`).set('Authorization', client.auth),
    refresh: () => request(h.app).post(`/link/v1/connections/${id}/refresh`).set('Authorization', client.auth),
  };
}

it('activates a Notion Link connection and saves rotated credentials across refreshes', async () => {
  const provider = notionProvider({ ...initial, expires_in: 3600 });
  const link = await activateNotion();
  expect(await link.stored()).toMatchObject({ ...initial, expires_at: expect.any(String) });

  const raw = await delegate(h.app, { connection_id: link.id, token_format: 'raw' });
  expect(raw.status).toBe(400);
  expect(raw.body.error).toBe('invalid_request');
  expect(raw.body.access_token).toBeUndefined();

  const refreshed = await link.refresh();
  expect(refreshed.status).toBe(200);
  expect(refreshed.body).toEqual({ connection_id: link.id, status: 'active' });
  expect(await link.stored()).toEqual(rotated);
  expect((await link.status()).body.grant.scopes).toEqual(['content']);

  provider.fail('internal_server_error', 500);
  const failed = await link.refresh();
  expect(failed.status).toBe(503);
  expect(failed.body.error).toBe('temporarily_unavailable');
  expect(failed.text).not.toContain('fixture private detail');
  expect(await link.stored()).toEqual(rotated);
  expect((await link.status()).body.status).toBe('active');

  provider.reply({ access_token: 'fixture-access-next', refresh_token: null });
  expect((await link.refresh()).status).toBe(200);
  expect(await link.stored()).toEqual({ ...rotated, access_token: 'fixture-access-next' });

  provider.fail('invalid_grant', 400);
  const reauth = await link.refresh();
  expect(reauth.status).toBe(200);
  expect(reauth.body).toEqual({ connection_id: link.id, status: 'needs_reauth', status_reason: 'grant_revoked' });
  expect(provider.refreshTokens).toEqual([initial.refresh_token, rotated.refresh_token, rotated.refresh_token, rotated.refresh_token]);
});

it('keeps an older Notion Link connection usable when it has no expiry or refresh token', async () => {
  const provider = notionProvider({ access_token: initial.access_token });
  const link = await activateNotion();
  const refreshed = await link.refresh();
  expect(refreshed.status).toBe(200);
  expect(refreshed.body).toEqual({ connection_id: link.id, status: 'active' });
  expect(await link.stored()).toEqual({ access_token: initial.access_token });
  expect((await delegate(h.app, { connection_id: link.id })).status).toBe(200);
  expect(provider.refreshTokens).toEqual([]);
});

async function connectNotion() {
  const auth = `Bearer ${ADMIN_TOKEN}`;
  const start = await request(h.app).post('/connect/notion/start').set('Authorization', auth)
    .send({ user_id: 'alice', scopes: ['notion.read'] });
  expect(start.status).toBe(200);
  const location = await request(h.app).get(start.body.url).set('Authorization', auth);
  expect(location.status).toBe(302);
  const state = new URL(location.headers.location).searchParams.get('state');
  const connected = await request(h.app).get('/connect/notion/callback').query({ state, code: 'fixture-code' });
  expect(connected.status).toBe(200);
}

const connection = { provider: 'notion', userId: 'alice' };
const getAccessToken = () => request(h.app).get('/api/token/notion').set('Authorization', `Bearer ${AGENT_TOKEN}`).query({ user_id: 'alice' });

it('refreshes an expired ordinary vault credential and persists the replacement pair', async () => {
  const provider = notionProvider({ ...initial, expires_in: 3600 });
  await connectNotion();
  const { vault } = h.server;
  const stored = await vault.getStored(connection);
  expect(stored).toMatchObject({ refreshToken: initial.refresh_token, scopes: ['notion.read'], expiresAt: expect.any(Date) });
  if (!stored) throw new Error('Expected an ordinary Notion vault entry');
  await vault.store({ ...stored, expiresAt: new Date(0) });

  provider.fail('internal_server_error', 500);
  expect((await getAccessToken()).status).toBe(404);
  expect(await vault.getStored(connection)).toMatchObject({ accessToken: initial.access_token, refreshToken: initial.refresh_token });

  provider.reply(rotated);
  const response = await getAccessToken();
  expect(response.status).toBe(200);
  expect(response.body).toEqual({ provider: 'notion', accessToken: rotated.access_token, expiresAt: null, scopes: ['notion.read'] });
  expect(await vault.getStored(connection)).toMatchObject({ accessToken: rotated.access_token, refreshToken: rotated.refresh_token, scopes: ['notion.read'] });
  expect((await vault.getStored(connection))?.expiresAt).toBeUndefined();

  expect((await getAccessToken()).status).toBe(200);
  expect(provider.refreshTokens).toEqual([initial.refresh_token, initial.refresh_token]);
});

it('reads an ordinary Notion credential with unknown expiry and no refresh token', async () => {
  const provider = notionProvider({ access_token: initial.access_token, refresh_token: null });
  await connectNotion();
  const response = await getAccessToken();
  expect(response.status).toBe(200);
  expect(response.body).toEqual({ provider: 'notion', accessToken: initial.access_token, expiresAt: null, scopes: ['notion.read'] });
  expect(provider.refreshTokens).toEqual([]);
});
