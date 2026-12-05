import { once } from 'node:events';
import { createServer } from 'node:http';
import { expect, it } from 'vitest';
import { NotionAdapter } from '../adapters/notion.js';
import { OAuthClient } from '../client.js';

const clientId = 'fixture-client';
const clientSecret = 'fixture-secret';
const redirectUri = 'https://client.example/callback';

it('retains and redeems the refresh token issued by the Notion token endpoint', async () => {
  const requests: unknown[] = [];
  const server = createServer(async (req, res) => {
    req.setEncoding('utf8');
    let body = '';
    for await (const chunk of req) body += chunk;
    requests.push({
      path: req.url,
      method: req.method,
      authorization: req.headers.authorization,
      contentType: req.headers['content-type'],
      version: req.headers['notion-version'],
      body,
    });
    const exchange = requests.length === 1;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      access_token: exchange ? 'fixture-access' : 'fixture-access-rotated',
      refresh_token: exchange ? 'fixture-refresh' : 'fixture-refresh-rotated',
      token_type: 'bearer',
    }));
  });
  server.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Expected a TCP listener');
    const adapter = new NotionAdapter();
    Object.defineProperty(adapter, 'tokenUrl', { value: `http://127.0.0.1:${address.port}/v1/oauth/token` });
    const client = new OAuthClient({ adapter, clientId, clientSecret, redirectUri });

    const tokens = await client.exchangeCode({ code: 'fixture-code' });
    expect(tokens.refresh_token).toBe('fixture-refresh');
    expect(tokens.expires_in).toBeUndefined();
    if (!tokens.refresh_token) throw new Error('The exchange returned no refresh token');
    const refreshed = await client.refreshToken(tokens.refresh_token);
    expect(refreshed).toEqual({ access_token: 'fixture-access-rotated', refresh_token: 'fixture-refresh-rotated' });

    const requestHeaders = {
      path: '/v1/oauth/token',
      method: 'POST',
      authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString('base64')}`,
      contentType: 'application/json',
      version: '2022-06-28',
    };
    expect(requests).toEqual([
      { ...requestHeaders, body: JSON.stringify({ grant_type: 'authorization_code', code: 'fixture-code', redirect_uri: redirectUri }) },
      { ...requestHeaders, body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: 'fixture-refresh' }) },
    ]);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});
