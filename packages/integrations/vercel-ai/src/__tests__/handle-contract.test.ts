import { createHash } from 'node:crypto';
import { generateAgentIdentity } from '@credninja/sdk';
import { afterEach, expect, it, vi } from 'vitest';
import { credDelegateTool, credUseTool } from '../index';

const baseUrl = 'https://cred.example.test';
const url = 'https://www.googleapis.com/calendar/v3/calendars/primary/events';
const agentToken = 'cred_at_YOUR_AGENT_TOKEN';
const scopes = ['calendar.readonly'];
const toolContext = { toolCallId: 'example-tool-call', messages: [] };
const delegateOptions = { agentToken, baseUrl, userId: 'example-user', appClientId: 'example-app' };

afterEach(() => vi.unstubAllGlobals());

function proofPart(request: Request, index: number): unknown {
  const part = request.headers.get('DPoP')?.split('.')[index];
  if (!part) throw new Error('Missing DPoP proof');
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

it('delegates and exercises a handle with the same real SDK identity', async () => {
  const agentIdentity = await generateAgentIdentity();
  const token = 'EXAMPLE_DELEGATION_TOKEN';
  const delegationId = 'example-delegation';
  const body = { items: [] };
  const fetchStub = vi.fn(async (...args: Parameters<typeof fetch>) => {
    const request = new Request(...args);
    expect(request.method).toBe('POST');
    expect(proofPart(request, 0)).toMatchObject({
      alg: 'EdDSA', typ: 'dpop+jwt',
      jwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(agentIdentity.publicKey).toString('base64url') },
    });
    const claims = { htm: 'POST', htu: request.url };
    if (request.url === `${baseUrl}/api/v1/delegate`) {
      expect(proofPart(request, 1)).toMatchObject(claims);
      expect(request.headers.get('Authorization')).toBe(`Bearer ${agentToken}`);
      const wire = await request.json();
      expect(wire).toEqual({
        service: 'google', scopes, user_id: 'example-user', appClientId: 'example-app',
        token_format: 'handle', agent_did: agentIdentity.did,
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: expect.stringMatching(/^[\w-]+\.[\w-]+\.[\w-]+$/),
      });
      const assertionClaims: unknown = JSON.parse(Buffer.from(wire.client_assertion.split('.')[1], 'base64url').toString('utf8'));
      expect(assertionClaims).toMatchObject({
        iss: agentIdentity.did, sub: agentIdentity.did, aud: request.url,
      });
      return Response.json({
        access_token: token, token_type: 'DPoP', cnf: { jkt: 'example-thumbprint' },
        delegation_id: delegationId, service: 'google', scopes, expires_in: 900,
      });
    }
    expect(request.url).toBe(`${baseUrl}/api/v1/use`);
    expect(proofPart(request, 1)).toMatchObject({
      ...claims,
      ath: createHash('sha256').update(token).digest('base64url'),
      cred_req: createHash('sha256').update(JSON.stringify({ method: 'GET', url })).digest('base64url'),
    });
    expect(request.headers.get('Authorization')).toBe(`DPoP ${token}`);
    expect(await request.json()).toEqual({ url, method: 'GET' });
    return Response.json({ ok: true, status: 200, body });
  });
  vi.stubGlobal('fetch', fetchStub);

  const delegate = credDelegateTool({ ...delegateOptions, agentIdentity });
  const use = credUseTool({ baseUrl, agentToken, agentIdentity });
  const delegated = await delegate.execute?.({ service: 'google', scopes }, toolContext);
  expect(delegated).toMatchObject({ delegationId, tokenType: 'DPoP', userId: 'example-user' });
  expect(delegated).not.toHaveProperty('accessToken');
  expect(JSON.stringify(delegated)).not.toContain(token);
  expect(JSON.stringify(delegated)).not.toContain(Buffer.from(agentIdentity.privateKey).toString('hex'));
  await expect(use.execute?.({ delegationId, url, method: 'GET' }, toolContext)).resolves.toEqual({
    ok: true, status: 200, body,
  });
  expect(fetchStub).toHaveBeenCalledTimes(2);
});

it('refuses missing identity for handles and preserves explicitly configured raw mode', async () => {
  const fetchStub = vi.fn(async (...args: Parameters<typeof fetch>) => {
    const request = new Request(...args);
    expect(request.url).toBe(`${baseUrl}/api/v1/delegate`);
    expect(request.headers.has('DPoP')).toBe(false);
    expect(await request.json()).toMatchObject({ token_format: 'raw' });
    return Response.json({
      access_token: 'EXAMPLE_PROVIDER_TOKEN', token_type: 'Bearer',
      service: 'google', scopes, delegation_id: 'example-raw-delegation',
    });
  });
  vi.stubGlobal('fetch', fetchStub);

  const handle = credDelegateTool(delegateOptions);
  const input = { service: 'google', scopes };
  await expect(handle.execute?.(input, toolContext)).rejects.toMatchObject({
    code: 'invalid_config', message: expect.stringContaining('agentIdentity'),
  });
  expect(fetchStub).not.toHaveBeenCalled();

  const raw = credDelegateTool({ ...delegateOptions, tokenFormat: 'raw' });
  await expect(raw.execute?.(input, toolContext)).resolves.toMatchObject({
    accessToken: 'EXAMPLE_PROVIDER_TOKEN', tokenType: 'Bearer',
  });
  expect(fetchStub).toHaveBeenCalledTimes(1);
});
