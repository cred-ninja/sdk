/**
 * A DPoP proof authorizes exactly one request: the method, URL, Delegation
 * Token and JSON body it names, from the key the delegation is bound to,
 * inside its freshness window, and once. Any deviation in one of those is
 * refused without spending the proof's jti, and the same body sent in another
 * byte form (member order, whitespace, escapes) is the same request.
 *
 * Fixed bugs this covers:
 * - 3429800 a handle id and the shared Bearer credential were enough to use a
 *   handle: no proof by the agent's key, naming the request and the handle,
 *   was required at /api/v1/delegate or /api/v1/use.
 * - CHANGELOG 2.0.0 "BREAKING: no provider tokens, and one proof per upstream
 *   call": a proof made for one upstream call could carry another, because it
 *   did not name the request body (cred_req).
 * - 59ae504 /api/v1/use hashed req.body after Web Bot Auth had added members
 *   to it, so a caller using both was refused on every valid proof.
 * - 2514f24 the jti replay cache swept every entry on every request; the
 *   sweep now runs at most once per second and must still never forget a jti
 *   whose proof is acceptable.
 */
import { describe, it, expect, beforeAll, afterEach, vi } from 'vitest';
import fc from 'fast-check';
import request from 'supertest';
import crypto from 'node:crypto';
import { createDpopProof } from '@credninja/sdk';
import { didKeyConfirmation } from '@credninja/attenuation';
import { verifyDpopProof } from '../dpop.js';
import { createJtiReplayCache } from '../delegation-grants.js';
import { newAgent, type AgentIdentity } from './token-helpers.js';
import {
  ID_BASE, ID_BEARER, USERINFO, JSON_FORMS, athOf, cleanupIdServers, connectGoogle, craftDpopProof, credReqOf,
  idServer, jsonText, mockUpstream, publicJwkOf, quietConsole, rotating, type IdServer, type JsonForm,
} from './id-property-helpers.js';

const NOW = 1_900_000_000;
const HTU = `${ID_BASE}/api/v1/use`;
const TOKEN = 'eyJ0eXAiOiJkdCtqd3QifQ.eyJqdGkiOiJkZWxfZXhhbXBsZSJ9.c2lnbmF0dXJl';
const BODY = { url: USERINFO, method: 'GET' };

let agent: AgentIdentity;
let other: AgentIdentity;

beforeAll(async () => {
  agent = await newAgent();
  other = await newAgent();
});

afterEach(() => {
  vi.restoreAllMocks();
  cleanupIdServers();
});

function validClaims(over: Record<string, unknown> = {}): Record<string, unknown> {
  return { htm: 'POST', htu: HTU, iat: NOW, jti: 'jti-under-test', ath: athOf(TOKEN), cred_req: credReqOf(BODY), ...over };
}

function check(proof: unknown, seen: Set<string>, nowSeconds = NOW) {
  return verifyDpopProof(proof, {
    agentDid: agent.did,
    htm: 'POST',
    htu: HTU,
    ath: athOf(TOKEN),
    req: credReqOf(BODY),
    nowSeconds,
    seenJti: (key) => (seen.has(key) ? true : (seen.add(key), false)),
  });
}

/** The verdict, that an accepted proof is spent, and that a refused one spends nothing. */
function expectVerdict(proof: unknown, accept: boolean, nowSeconds = NOW): void {
  const seen = new Set<string>();
  expect(check(proof, seen, nowSeconds).ok).toBe(accept);
  if (accept) {
    expect(seen.size).toBe(1);
    expect(check(proof, seen, nowSeconds).ok).toBe(false);
  } else {
    expect(seen.size).toBe(0);
    expect(check(craftDpopProof(agent, validClaims()), seen).ok).toBe(true);
  }
}

const mostly = <T>(good: T, ...bad: T[]) => fc.oneof({ weight: 3, arbitrary: fc.constant(good) }, { weight: 1, arbitrary: fc.constantFrom(...bad) });

describe('verifyDpopProof', () => {
  it('accepts a proof only for the method it names and for the same scheme, host, port and path, whatever the query or fragment', () => {
    const request = fc.record({
      htm: mostly<unknown>('POST', 'GET', 'PUT', 'DELETE', 'post', 'Post', ' POST', 'POST ', '', null, ['POST']),
      scheme: mostly('http', 'HTTP', 'Http', 'https', 'ftp', 'ws'),
      host: mostly('localhost', 'LOCALHOST', 'LocalHost', '127.0.0.1', 'localhost.attacker.example', 'attacker.example', 'localhost@attacker.example'),
      port: mostly(':3456', ':3457', '', ':80', ':443'),
      path: mostly('/api/v1/use', '/api/v1/use/', '/api/v1/delegate', '/API/V1/USE', '/api/v1/use/extra', '/api/v1', ''),
      query: fc.constantFrom('', '?', '?x=1', '?htu=https://attacker.example/'),
      fragment: fc.constantFrom('', '#', '#y'),
    });
    fc.assert(fc.property(request, (r) => {
      const accept = r.htm === 'POST' && r.scheme.toLowerCase() === 'http' && r.host.toLowerCase() === 'localhost'
        && r.port === ':3456' && r.path === '/api/v1/use';
      const htu = `${r.scheme}://${r.host}${r.port}${r.path}${r.query}${r.fragment}`;
      expectVerdict(craftDpopProof(agent, validClaims({ htm: r.htm, htu })), accept);
    }), {
      examples: [
        [{ htm: 'GET', scheme: 'http', host: 'localhost', port: ':3456', path: '/api/v1/use', query: '', fragment: '' }],
        [{ htm: 'POST', scheme: 'http', host: 'localhost', port: ':3456', path: '/api/v1/delegate', query: '', fragment: '' }],
        [{ htm: 'POST', scheme: 'https', host: 'attacker.example', port: ':3456', path: '/api/v1/use', query: '', fragment: '' }],
        [{ htm: 'POST', scheme: 'HTTP', host: 'LOCALHOST', port: ':3456', path: '/api/v1/use', query: '?x=1', fragment: '#y' }],
      ],
    });
  });

  it('refuses an htu that is not an http(s) URL string', () => {
    const notUrl = fc.oneof(
      fc.string().filter((text) => !text.includes(':')),
      fc.constantFrom<unknown>(null, 7, true, [HTU], { href: HTU }, '/api/v1/use', '//localhost:3456/api/v1/use', 'ftp://localhost:3456/api/v1/use'),
    );
    fc.assert(fc.property(notUrl, (htu) => {
      expectVerdict(craftDpopProof(agent, validClaims({ htu })), false);
    }));
  });

  it('accepts a proof only with the hash of the presented token and of the request body, and with a jti of 1 to 256 characters', () => {
    const otherBody = fc.constantFrom<unknown>(
      { url: USERINFO, method: 'DELETE' },
      { url: 'https://www.googleapis.com/oauth2/v3/tokeninfo', method: 'GET' },
      { url: USERINFO, method: 'GET', extra_headers: { 'X-HTTP-Method-Override': 'DELETE' } },
      { url: USERINFO, method: 'GET', body: null },
      {},
    );
    const deviation = fc.oneof(
      fc.constant({ over: {}, accept: true }),
      fc.string({ minLength: 1 }).filter((t) => t !== TOKEN).map((t) => ({ over: { ath: athOf(t) }, accept: false })),
      fc.constantFrom<unknown>(undefined, null, '', TOKEN, athOf(TOKEN).toUpperCase(), `${athOf(TOKEN)}A`, athOf(TOKEN).slice(1)).map((ath) => ({ over: { ath }, accept: false })),
      otherBody.map((b) => ({ over: { cred_req: credReqOf(b) }, accept: false })),
      fc.constantFrom<unknown>(undefined, null, '', `${credReqOf(BODY)}=`, JSON.stringify(BODY)).map((cred_req) => ({ over: { cred_req }, accept: false })),
      fc.constantFrom<unknown>(undefined, null, '', 7, ['jti'], 'j'.repeat(257)).map((jti) => ({ over: { jti }, accept: false })),
      fc.constantFrom('j', 'j'.repeat(256)).map((jti) => ({ over: { jti }, accept: true })),
    );
    fc.assert(fc.property(deviation, ({ over, accept }) => {
      expectVerdict(craftDpopProof(agent, validClaims(over)), accept);
    }), {
      examples: [
        [{ over: { ath: athOf('another.delegation.token') }, accept: false }],
        [{ over: { cred_req: credReqOf({ url: USERINFO, method: 'DELETE' }) }, accept: false }],
        [{ over: { cred_req: undefined }, accept: false }],
        [{ over: { ath: undefined }, accept: false }],
      ],
    });
  });

  it('accepts a proof from 60 seconds before its iat to 120 seconds after it, and at no other instant', () => {
    const elapsed = fc.oneof(
      fc.constantFrom(-62, -61, -60, -59, -1, 0, 1, 119, 120, 121, 122),
      fc.integer({ min: -100_000, max: 100_000 }),
    );
    fc.assert(fc.property(elapsed, (seconds) => {
      const proof = craftDpopProof(agent, validClaims());
      const seen = new Set<string>();
      const accept = seconds >= -60 && seconds <= 120;
      expect(check(proof, seen, NOW + seconds).ok).toBe(accept);
      expect(seen.size).toBe(accept ? 1 : 0);
    }), { examples: [[-61], [-60], [120], [121]] });
  });

  it('refuses an iat that is not a finite number', () => {
    fc.assert(fc.property(fc.constantFrom<unknown>(undefined, null, String(NOW), [NOW], { iat: NOW }, true), (iat) => {
      expectVerdict(craftDpopProof(agent, validClaims({ iat })), false);
    }));
  });

  it('accepts a proof only when the key in its header is the bound agent\'s key and that key signed these exact bytes', () => {
    const forgery = fc.oneof(
      fc.constantFrom('other-agent', 'forged-jwk', 'swapped-jwk', 'private-jwk', 'no-jwk', 'alg-none', 'alg-es256', 'alg-missing', 'typ-jwt', 'typ-missing', 'swapped-claims')
        .map((kind) => ({ kind, at: 0, to: 'A' })),
      fc.record({ kind: fc.constant('one-character'), at: fc.nat(), to: fc.constantFrom(...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_') }),
    );
    fc.assert(fc.property(forgery, ({ kind, at, to }) => {
      const good = craftDpopProof(agent, validClaims());
      const [h, c, s] = good.split('.') as [string, string, string];
      let proof: string;
      switch (kind) {
        case 'other-agent': proof = craftDpopProof(other, validClaims()); break;
        case 'forged-jwk': proof = craftDpopProof(other, validClaims(), { jwk: publicJwkOf(agent) }); break;
        case 'swapped-jwk': proof = craftDpopProof(agent, validClaims(), { jwk: publicJwkOf(other) }); break;
        case 'private-jwk': proof = craftDpopProof(agent, validClaims(), { jwk: { ...publicJwkOf(agent), d: 'AAAA' } }); break;
        case 'no-jwk': proof = craftDpopProof(agent, validClaims(), { jwk: undefined }); break;
        case 'alg-none': proof = craftDpopProof(agent, validClaims(), { alg: 'none' }); break;
        case 'alg-es256': proof = craftDpopProof(agent, validClaims(), { alg: 'ES256' }); break;
        case 'alg-missing': proof = craftDpopProof(agent, validClaims(), { alg: undefined }); break;
        case 'typ-jwt': proof = craftDpopProof(agent, validClaims(), { typ: 'JWT' }); break;
        case 'typ-missing': proof = craftDpopProof(agent, validClaims(), { typ: undefined }); break;
        case 'swapped-claims': {
          const elsewhere = craftDpopProof(agent, validClaims({ htu: 'https://attacker.example/api/v1/use' })).split('.')[1]!;
          proof = `${h}.${c}.${s}`.replace(c, elsewhere);
          break;
        }
        default: {
          const signed = `${h}.${c}.${s.slice(0, -1)}`;
          const index = at % signed.length;
          fc.pre(signed[index] !== '.' && signed[index] !== to);
          proof = `${signed.slice(0, index)}${to}${signed.slice(index + 1)}${s.slice(-1)}`;
        }
      }
      expectVerdict(proof, false);
    }), {
      examples: [
        [{ kind: 'other-agent', at: 0, to: 'A' }],
        [{ kind: 'forged-jwk', at: 0, to: 'A' }],
        [{ kind: 'swapped-jwk', at: 0, to: 'A' }],
        [{ kind: 'alg-none', at: 0, to: 'A' }],
      ],
    });
  });
});

describe('DPoP jti replay cache', () => {
  type Step = { advance: number; replay: number | null; who: 0 | 1; jti: string; age: number };

  it('never accepts one proof twice, and one agent\'s jti does not spend another agent\'s', () => {
    const step: fc.Arbitrary<Step> = fc.record({
      advance: fc.oneof(fc.constantFrom(0, 0, 1, 59, 60, 61, 119, 120, 121, 180, 181), fc.integer({ min: 0, max: 200 })),
      replay: fc.option(fc.nat({ max: 30 }), { nil: null }),
      who: fc.constantFrom<0 | 1>(0, 1),
      jti: fc.constantFrom('a', 'b', 'c', 'd', 'e'),
      age: fc.constantFrom(-61, -60, 0, 0, 0, 60, 120, 121),
    });
    fc.assert(fc.property(fc.array(step, { minLength: 2, maxLength: 12 }), (steps) => {
      const agents = [agent, other];
      let clock = NOW;
      const cache = createJtiReplayCache(() => clock);
      const presented: Array<{ who: 0 | 1; jti: string; iat: number; proof: string }> = [];
      const acceptedProofs = new Set<string>();
      const acceptedKeys = new Set<string>();
      for (const s of steps) {
        clock += s.advance;
        let p = s.replay !== null && presented.length > 0 ? presented[s.replay % presented.length]! : undefined;
        if (!p) {
          const iat = clock - s.age;
          p = { who: s.who, jti: s.jti, iat, proof: craftDpopProof(agents[s.who]!, validClaims({ iat, jti: s.jti })) };
          presented.push(p);
        }
        const result = verifyDpopProof(p.proof, {
          agentDid: agents[p.who]!.did, htm: 'POST', htu: HTU, ath: athOf(TOKEN), req: credReqOf(BODY), nowSeconds: clock, seenJti: cache,
        });
        const id = `${p.who}|${p.jti}|${p.iat}`;
        const key = `${p.who}|${p.jti}`;
        const fresh = clock - p.iat >= -60 && clock - p.iat <= 120;
        if (!fresh || acceptedProofs.has(id)) expect(result.ok).toBe(false);
        else if (!acceptedKeys.has(key)) expect(result.ok).toBe(true);
        if (result.ok) {
          acceptedProofs.add(id);
          acceptedKeys.add(key);
        }
      }
    }), {
      examples: [
        [[{ advance: 0, replay: null, who: 0, jti: 'a', age: 0 }, { advance: 120, replay: 0, who: 0, jti: 'a', age: 0 }]],
        [[{ advance: 0, replay: null, who: 0, jti: 'a', age: 0 }, { advance: 61, replay: 0, who: 0, jti: 'a', age: 0 }]],
        [[{ advance: 0, replay: null, who: 0, jti: 'a', age: 0 }, { advance: 0, replay: null, who: 1, jti: 'a', age: 0 }]],
      ],
    });
  });

  it('sweeps its entries at most once per clock second, however many proofs arrive in that second', () => {
    const batch = fc.record({ advance: fc.constantFrom(0, 0, 0, 1, 2, 200), proofs: fc.integer({ min: 1, max: 25 }) });
    fc.assert(fc.property(fc.array(batch, { minLength: 1, maxLength: 8 }), (batches) => {
      let clock = NOW;
      const cache = createJtiReplayCache(() => clock);
      const iterate = vi.spyOn(Map.prototype, Symbol.iterator as never);
      try {
        let n = 0;
        let seconds = 1;
        let replays = 0;
        const before = iterate.mock.calls.length;
        for (let i = 0; i < batches.length; i++) {
          const b = batches[i]!;
          if (i > 0 && b.advance > 0) seconds += 1;
          if (i > 0) clock += b.advance;
          for (let k = 0; k < b.proofs; k++) if (cache(`jti-${n++}`, clock + 120)) replays += 1;
        }
        const sweeps = iterate.mock.calls.length - before;
        expect(replays).toBe(0);
        expect(sweeps).toBeLessThanOrEqual(seconds);
      } finally {
        iterate.mockRestore();
      }
    }), { examples: [[[{ advance: 0, proofs: 25 }]]] });
  });
});

const leaf = fc.oneof(
  fc.string({ unit: 'grapheme', maxLength: 12 }).filter((s) => s.isWellFormed()),
  fc.integer(),
  fc.double({ noNaN: true, noDefaultInfinity: true }),
  fc.boolean(),
  fc.constant(null),
);
const jsonKey = fc.oneof(
  fc.string({ unit: 'grapheme', maxLength: 8 }).filter((s) => s.isWellFormed()),
  fc.constantFrom('__proto__', 'constructor', 'toString', '\u00e9', 'e\u0301', '\u{1f600}', '10', '9', ''),
);
const jsonTree = fc.letrec<{ node: unknown }>((tie) => ({
  node: fc.oneof(
    { maxDepth: 3 },
    leaf,
    fc.array(tie('node'), { maxLength: 4 }),
    fc.array(fc.tuple(jsonKey, tie('node')), { maxLength: 4 }).map((pairs) => Object.fromEntries(pairs)),
  ),
})).node;
const RESERVED = new Set(['url', 'method', 'body', 'extra_headers', 'delegation_id', 'web_bot_auth_key_id', 'signature_agent']);
const extraMembers = fc.array(fc.tuple(jsonKey.filter((k) => !RESERVED.has(k)), jsonTree), { maxLength: 5 });

function useBodyWith(members: Array<[string, unknown]>): Record<string, unknown> {
  const body: Record<string, unknown> = Object.create(null);
  body.url = USERINFO;
  body.method = 'GET';
  for (const [k, v] of members) Object.defineProperty(body, k, { value: v, enumerable: true, writable: true, configurable: true });
  return body;
}

type UseDeviation = 'no-proof' | 'method' | 'url' | 'other-token' | 'no-cred-req' | 'body-url' | 'body-method' | 'body-headers'
  | 'body-member-added' | 'body-member-dropped' | 'other-key' | 'stale' | 'future' | 'two-headers';
const USE_DEVIATIONS: UseDeviation[] = ['no-proof', 'method', 'url', 'other-token', 'no-cred-req', 'body-url', 'body-method', 'body-headers',
  'body-member-added', 'body-member-dropped', 'other-key', 'stale', 'future', 'two-headers'];

describe('POST /api/v1/use', () => {
  function signWebBotAuth(keyId: string, privateKey: crypto.KeyObject): Record<string, string> {
    const created = Math.floor(Date.now() / 1000);
    const nonce = crypto.randomBytes(12).toString('base64url');
    const signatureAgent = `${ID_BASE}/.well-known/http-message-signatures-directory`;
    const params = `("@authority" "signature-agent");created=${created};expires=${created + 60};nonce="${nonce}";alg="ed25519";keyid="${keyId}";tag="web-bot-auth"`;
    const base = [`"@authority": localhost:3456`, `"signature-agent": "${signatureAgent}"`, `"@signature-params": ${params}`].join('\n');
    return {
      Host: 'localhost:3456',
      'Signature-Agent': `"${signatureAgent}"`,
      'Signature-Input': `sig1=${params}`,
      Signature: `sig1=:${crypto.sign(null, Buffer.from(base, 'utf8'), privateKey).toString('base64')}:`,
    };
  }

  async function fixture() {
    const server = await idServer({ allowAgentsWithoutPermission: true, webBotAuthMode: 'optional' });
    await connectGoogle(server, 'alice');
    const mint = async () => {
      const res = await request(server.app).post('/api/v1/delegate').set('Authorization', `Bearer ${ID_BEARER}`)
        .set('DPoP', createDpopProof(agent, 'POST', `${ID_BASE}/api/v1/delegate`))
        .send({ service: 'google', user_id: 'alice', scopes: ['openid', 'email'], agent_did: agent.did });
      expect(res.status).toBe(200);
      return res.body.access_token as string;
    };
    const wba = crypto.generateKeyPairSync('ed25519');
    const key = await request(server.app).post('/api/v1/web-bot-auth/keys').set('Authorization', `Bearer ${ID_BEARER}`)
      .send({ public_key: Buffer.from(wba.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32)).toString('base64') });
    expect(key.status).toBe(201);
    return { server, token: await mint(), otherToken: await mint(), keyId: key.body.key_id as string, wbaKey: wba.privateKey };
  }

  function post(server: IdServer, token: string, proof: string | undefined, text: string, extraHeaders: Record<string, string>) {
    const req = request(server.app).post('/api/v1/use').set('Authorization', `DPoP ${token}`).set('Content-Type', 'application/json');
    if (proof !== undefined) req.set('DPoP', proof);
    for (const [name, value] of Object.entries(extraHeaders)) req.set(name, value);
    return req.send(text);
  }

  it('serves a body in any JSON byte form under a proof for its value exactly once, and refuses a proof that deviates in one field', async () => {
    quietConsole();
    const upstream = mockUpstream();
    const next = rotating(fixture, 30);
    await fc.assert(fc.asyncProperty(
      extraMembers,
      fc.constantFrom<JsonForm>(...JSON_FORMS),
      fc.constantFrom<UseDeviation>(...USE_DEVIATIONS),
      fc.boolean(),
      async (members, form, deviation, signed) => {
        const { server, token, otherToken, keyId, wbaKey } = await next();
        const body = useBodyWith(members);
        const sign = () => (signed ? signWebBotAuth(keyId, wbaKey) : {});
        const calls = upstream.mock.calls.length;
        const nowSeconds = Math.floor(Date.now() / 1000);
        const claims = (over: Record<string, unknown> = {}) => ({
          htm: 'POST', htu: HTU, iat: nowSeconds, jti: crypto.randomUUID(), ath: athOf(token), cred_req: credReqOf(body), ...over,
        });

        let sentBody = body;
        let badProof: string | undefined;
        switch (deviation) {
          case 'no-proof': badProof = undefined; break;
          case 'method': badProof = craftDpopProof(agent, claims({ htm: 'GET' })); break;
          case 'url': badProof = craftDpopProof(agent, claims({ htu: `${ID_BASE}/api/v1/delegate` })); break;
          case 'other-token': badProof = craftDpopProof(agent, claims({ ath: athOf(otherToken) })); break;
          case 'no-cred-req': badProof = craftDpopProof(agent, claims({ cred_req: undefined })); break;
          case 'other-key': badProof = craftDpopProof(other, claims()); break;
          case 'stale': badProof = craftDpopProof(agent, claims({ iat: nowSeconds - 125 })); break;
          case 'future': badProof = craftDpopProof(agent, claims({ iat: nowSeconds + 65 })); break;
          case 'two-headers': badProof = `${craftDpopProof(agent, claims())}, ${craftDpopProof(agent, claims())}`; break;
          default: {
            badProof = craftDpopProof(agent, claims());
            const changed = useBodyWith(members);
            if (deviation === 'body-url') changed.url = 'https://www.googleapis.com/oauth2/v3/tokeninfo';
            else if (deviation === 'body-method') changed.method = 'DELETE';
            else if (deviation === 'body-headers') changed.extra_headers = { 'X-HTTP-Method-Override': 'DELETE' };
            else if (deviation === 'body-member-dropped' && members.length > 0) delete changed[members[0]![0]];
            else changed['member added after signing'] = 1;
            sentBody = changed;
          }
        }
        const refused = await post(server, token, badProof, jsonText(sentBody, form), sign());
        expect(refused.status).toBe(401);
        expect(refused.body.error).toBe('invalid_dpop_proof');
        expect(refused.headers['www-authenticate']).toMatch(/^DPoP error="invalid_dpop_proof"/);
        expect(upstream.mock.calls.length).toBe(calls);

        const proof = createDpopProof(agent, 'POST', HTU, token, body);
        const served = await post(server, token, proof, jsonText(body, form), sign());
        expect(served.status).toBe(200);
        expect(upstream.mock.calls.length).toBe(calls + 1);

        const replayed = await post(server, token, proof, jsonText(body, form), sign());
        expect(replayed.status).toBe(401);
        expect(replayed.body.error).toBe('invalid_dpop_proof');
        expect(upstream.mock.calls.length).toBe(calls + 1);
      },
    ), {
      numRuns: 30,
      examples: [
        [[], 'compact', 'no-cred-req', true],
        [[], 'compact', 'body-method', false],
        [[['note', { b: 1, a: [true, null, 'é'] }]], 'reversed', 'other-token', false],
        [[['__proto__', { polluted: true }]], 'escaped', 'body-headers', true],
      ],
    });
  }, 30_000);
});

describe('POST /api/v1/delegate', () => {
  type Deviation = 'no-proof' | 'method' | 'url' | 'other-key' | 'stale' | 'future' | 'two-headers' | 'forged-jwk';

  it('issues a Delegation Token only on a fresh proof by the named agent for this route, once per proof', async () => {
    quietConsole();
    const next = rotating(async () => {
      const server = await idServer({ allowAgentsWithoutPermission: true });
      await connectGoogle(server, 'alice');
      return server;
    }, 15);
    const delegate = (server: IdServer, proof: string | undefined) => {
      const req = request(server.app).post('/api/v1/delegate').set('Authorization', `Bearer ${ID_BEARER}`);
      if (proof !== undefined) req.set('DPoP', proof);
      return req.send({ service: 'google', user_id: 'alice', scopes: ['openid'], agent_did: agent.did });
    };
    await fc.assert(fc.asyncProperty(
      fc.constantFrom<Deviation>('no-proof', 'method', 'url', 'other-key', 'stale', 'future', 'two-headers', 'forged-jwk'),
      async (deviation) => {
        const server = await next();
        const htu = `${ID_BASE}/api/v1/delegate`;
        const nowSeconds = Math.floor(Date.now() / 1000);
        const claims = (over: Record<string, unknown> = {}) => ({ htm: 'POST', htu, iat: nowSeconds, jti: crypto.randomUUID(), ...over });
        const bad: Record<Deviation, string | undefined> = {
          'no-proof': undefined,
          method: craftDpopProof(agent, claims({ htm: 'GET' })),
          url: craftDpopProof(agent, claims({ htu: HTU })),
          'other-key': craftDpopProof(other, claims()),
          stale: craftDpopProof(agent, claims({ iat: nowSeconds - 125 })),
          future: craftDpopProof(agent, claims({ iat: nowSeconds + 65 })),
          'two-headers': `${craftDpopProof(agent, claims())}, ${craftDpopProof(agent, claims())}`,
          'forged-jwk': craftDpopProof(other, claims(), { jwk: publicJwkOf(agent) }),
        };
        const refused = await delegate(server, bad[deviation]);
        expect(refused.status).toBe(401);
        expect(refused.body.error).toBe('invalid_dpop_proof');
        expect(refused.body.access_token).toBeUndefined();
        expect(refused.body.receipt).toBeUndefined();

        const proof = createDpopProof(agent, 'POST', htu);
        const issued = await delegate(server, proof);
        expect(issued.status).toBe(200);
        expect(issued.body.cnf).toEqual({ jkt: didKeyConfirmation(agent.did)!.jkt });

        const replayed = await delegate(server, proof);
        expect(replayed.status).toBe(401);
        expect(replayed.body.error).toBe('invalid_dpop_proof');
        expect(replayed.body.access_token).toBeUndefined();
      },
    ), { numRuns: 16, examples: [['no-proof'], ['other-key']] });
  });
});
