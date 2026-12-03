import { once } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import { createDpopProof } from '@credninja/sdk';
import { afterEach, expect, it, vi } from 'vitest';
import {
  BASE, CALENDAR, cleanupDirs, delegateWithHttpSig, httpSigHeaders, trustDomain, txnIssuer, wimseServer,
  type Workload,
} from './wimse-fixture.js';

afterEach(() => {
  vi.restoreAllMocks();
  cleanupDirs();
});

it('attributes interleaved successful WIMSE exercises on one connection to their own workload and transaction', async () => {
  const domain = trustDomain('audit.example');
  const first = domain.workload('/agent/first');
  const second = domain.workload('/agent/second');
  const issuer = txnIssuer(domain.name);
  const { app, agent, vault } = await wimseServer({
    domains: [domain],
    mapSubject: (agent) => [first, second].map(({ subject }) => ({ kind: 'wimse', subject, agentDid: agent.did })),
    txnTokens: { [domain.name]: issuer.trust() },
  });
  const mint = async (workload: Workload) => {
    const res = await delegateWithHttpSig(app, agent, workload, {}, { 'txn-token': issuer.mint() });
    expect(res.status).toBe(200);
    const id: unknown = res.body.delegation_id;
    const token: unknown = res.body.access_token;
    if (typeof id !== 'string' || typeof token !== 'string') throw new Error('Expected an issued Delegation Token');
    return { id, token };
  };
  const firstToken = await mint(first);
  const secondToken = await mint(second);
  expect(firstToken.id).not.toBe(secondToken.id);

  const firstUrl = `${CALENDAR}?maxResults=1`;
  const secondUrl = `${CALENDAR}?maxResults=2`;
  const firstAtUpstream = Promise.withResolvers<void>();
  const releaseFirst = Promise.withResolvers<void>();
  const reached: string[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
    reached.push(String(url));
    if (String(url) === firstUrl) {
      firstAtUpstream.resolve();
      await releaseFirst.promise;
    } else {
      expect(String(url)).toBe(secondUrl);
      releaseFirst.resolve();
    }
    return Response.json({ items: [] });
  });

  const server = http.createServer(app);
  await once(server.listen(0, '127.0.0.1'), 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected a TCP listener');
  const socket = net.createConnection({ host: '127.0.0.1', port: address.port });
  socket.setTimeout(3_000, () => socket.destroy(new Error('Pipelined exercises timed out')));
  socket.setEncoding('utf8');
  let replies = '';
  socket.on('data', (chunk: string) => { replies += chunk; });
  const ended = once(socket, 'end');

  const exercise = (workload: Workload, token: string, url: string, txn: string, connection: 'keep-alive' | 'close') => {
    const path = '/api/v1/use';
    const body = { url, method: 'GET' };
    const json = JSON.stringify(body);
    const headers = httpSigHeaders(workload, 'POST', path, { body: json, headers: {
      'content-type': 'application/json', authorization: `DPoP ${token}`, 'txn-token': issuer.mint({ txn }),
    } });
    // Pipeline two read-only broker operations over the same HTTP/1.1 socket.
    const fields = Object.entries({
      ...headers, host: `127.0.0.1:${address.port}`, connection,
      dpop: createDpopProof(agent, 'POST', `${BASE}${path}`, token, body), 'content-length': Buffer.byteLength(json),
    }).map(([name, value]) => `${name}: ${value}`);
    socket.write([`POST ${path} HTTP/1.1`, ...fields, '', json].join('\r\n'));
  };

  try {
    exercise(first, firstToken.token, firstUrl, 'audit-first', 'keep-alive');
    await Promise.race([
      firstAtUpstream.promise,
      ended.then(() => { throw new Error('Connection closed before the first exercise reached the upstream stub'); }),
    ]);
    exercise(second, secondToken.token, secondUrl, 'audit-second', 'close');
    await ended;
    expect(reached).toEqual([firstUrl, secondUrl]);
    expect([...replies.matchAll(/HTTP\/1\.1 (\d{3}) /g)].map((match) => match[1])).toEqual(['200', '200']);

    const access = vault.queryAuditEvents({ action: 'access' });
    expect(access).toHaveLength(2);
    for (const [workload, token, txn] of [[first, firstToken, 'audit-first'], [second, secondToken, 'audit-second']] as const) {
      expect(access.find((event) => event.metadata?.delegationId === token.id)).toMatchObject({
        outcome: 'success', actor: { id: agent.did }, metadata: {
          txn, workload: { subject: workload.subject, trustDomain: domain.name, proof: 'http-sig' },
        },
      });
    }
  } finally {
    releaseFirst.resolve();
    socket.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
