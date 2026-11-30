/**
 * Shared harness for the identity, proof, replay and time-window property
 * suites (the files prefixed `id-`). It builds a real server over a SQLite
 * vault in a temporary directory, crafts DPoP proofs with chosen header and
 * claims, and serializes one JSON value in several byte forms. Proofs for the
 * valid path come from the SDK (`createDpopProof`), so client and server are
 * both under test.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { vi } from 'vitest';
import { canonicalJson } from '@credninja/attenuation';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';
import type { AgentIdentity } from './token-helpers.js';

export const ID_BASE = 'http://localhost:3456';
export const ID_BEARER = `cred_at_${crypto.randomBytes(32).toString('hex')}`;
export const ID_ADMIN = `cred_admin_${crypto.randomBytes(32).toString('hex')}`;
export const USERINFO = 'https://www.googleapis.com/oauth2/v3/userinfo';
export const GOOGLE_SCOPES = ['openid', 'email', 'profile'];

export type IdServer = ReturnType<typeof createServer> & { dir: string };

const dirs: string[] = [];

/** Remove every temporary directory `idServer` created. */
export function cleanupIdServers(): void {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
}

/** A server over a fresh SQLite vault with one Google provider configured. */
export async function idServer(overrides: Partial<ServerConfig> = {}): Promise<IdServer> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-id-prop-'));
  dirs.push(dir);
  const server = createServer({
    port: 0,
    host: '127.0.0.1',
    vaultPassphrase: 'test-passphrase-not-for-production',
    vaultStorage: 'sqlite',
    vaultPath: path.join(dir, 'vault.sqlite'),
    tofuStorage: 'sqlite',
    tofuPath: path.join(dir, 'tofu.sqlite'),
    adminToken: ID_ADMIN,
    agentToken: ID_BEARER,
    redirectBaseUri: ID_BASE,
    providers: [{ slug: 'google', clientId: 'test-google-client-id', clientSecret: 'test-google-client-secret', defaultScopes: GOOGLE_SCOPES }],
    ...overrides,
  });
  await server.vault.init();
  await server.tofu.init();
  return { ...server, dir };
}

/** Store a Google connection for `userId`. */
export async function connectGoogle(
  server: IdServer,
  userId: string,
  opts: { accessToken?: string; refreshToken?: string; expiresInMs?: number; scopes?: string[] } = {},
): Promise<void> {
  await server.vault.store({
    provider: 'google',
    userId,
    accessToken: opts.accessToken ?? `ya29.${userId}`,
    ...(opts.refreshToken ? { refreshToken: opts.refreshToken } : {}),
    expiresAt: new Date(Date.now() + (opts.expiresInMs ?? 3600_000)),
    scopes: opts.scopes ?? GOOGLE_SCOPES,
  });
}

/** Grant `agent` a Permission on the Google connection. */
export async function grantGoogle(server: IdServer, agentDid: string, scopes: string[] = GOOGLE_SCOPES): Promise<string> {
  const permission = await server.vault.createPermission!({
    agentId: agentDid,
    connectionId: 'google',
    allowedScopes: scopes,
    delegatable: true,
    maxDelegationDepth: 3,
    requiresApproval: false,
    createdBy: 'admin',
  });
  return permission.id;
}

/**
 * A fixture rebuilt after `uses` calls. The server limits requests per route
 * and per app instance, so a property that sends several requests per run
 * takes a fresh app before the limit is reached.
 */
export function rotating<T>(build: () => Promise<T>, uses: number): () => Promise<T> {
  let current: T | undefined;
  let left = 0;
  return async () => {
    if (left === 0) {
      current = await build();
      left = uses;
    }
    left -= 1;
    return current as T;
  };
}

/** Silence the server's startup and refusal logging for the current test. */
export function quietConsole(): void {
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
}

/** Answer every upstream call with a small JSON document; returns the spy. */
export function mockUpstream() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify({ sub: 'alice' }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  }));
}

function privateKeyOf(agent: Pick<AgentIdentity, 'privateKey'>): crypto.KeyObject {
  return crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(agent.privateKey)]),
    format: 'der',
    type: 'pkcs8',
  });
}

/** The public JWK a DPoP proof by `agent` carries in its header. */
export function publicJwkOf(agent: Pick<AgentIdentity, 'privateKey'>): { kty: string; crv: string; x: string } {
  const jwk = crypto.createPublicKey(privateKeyOf(agent)).export({ format: 'jwk' }) as Record<string, string>;
  return { kty: jwk.kty!, crv: jwk.crv!, x: jwk.x! };
}

/**
 * A DPoP proof with exactly these claims, signed by `signer`. `header`
 * members replace the defaults (`alg`, `typ`, and the signer's own `jwk`); a
 * member set to undefined is left out.
 */
export function craftDpopProof(
  signer: Pick<AgentIdentity, 'privateKey'>,
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = `${encode({ alg: 'EdDSA', typ: 'dpop+jwt', jwk: publicJwkOf(signer), ...header })}.${encode(claims)}`;
  return `${input}.${crypto.sign(null, Buffer.from(input), privateKeyOf(signer)).toString('base64url')}`;
}

/** `ath` of a token, computed here rather than by the code under test. */
export function athOf(token: string): string {
  return crypto.createHash('sha256').update(token, 'ascii').digest('base64url');
}

/** `cred_req` of a request body: base64url SHA-256 of its RFC 8785 form. */
export function credReqOf(body: unknown): string {
  return crypto.createHash('sha256').update(canonicalJson(body), 'utf8').digest('base64url');
}

export type JsonForm = 'compact' | 'reversed' | 'spaced' | 'escaped';
export const JSON_FORMS: readonly JsonForm[] = ['compact', 'reversed', 'spaced', 'escaped'];

/**
 * One JSON value in a chosen byte form: member order reversed, whitespace
 * between tokens, or every non-ASCII character written as a \u escape. Every
 * form parses to the same value.
 */
export function jsonText(value: unknown, form: JsonForm): string {
  const gap = form === 'spaced' ? ' \n\t' : '';
  const text = (s: string) => {
    const quoted = JSON.stringify(s);
    if (form !== 'escaped') return quoted;
    let out = '';
    for (let i = 0; i < quoted.length; i++) {
      const code = quoted.charCodeAt(i);
      out += code > 0x7e ? `\\u${code.toString(16).padStart(4, '0')}` : quoted[i];
    }
    return out;
  };
  const emit = (v: unknown): string => {
    if (v === null || typeof v !== 'object') return typeof v === 'string' ? text(v) : JSON.stringify(v);
    if (Array.isArray(v)) return `[${gap}${v.map(emit).join(`${gap},${gap}`)}${gap}]`;
    const keys = Object.keys(v as Record<string, unknown>);
    if (form === 'reversed') keys.reverse();
    return `{${gap}${keys.map((k) => `${text(k)}${gap}:${gap}${emit((v as Record<string, unknown>)[k])}`).join(`${gap},${gap}`)}${gap}}`;
  };
  return emit(value);
}
