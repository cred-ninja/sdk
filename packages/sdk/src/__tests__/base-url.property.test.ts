/**
 * A cloud client accepts a base URL only when requests to it are protected: the
 * scheme is https, or the host is this machine (localhost, 127.0.0.1 or [::1]).
 * A host, user-info, path, query or fragment that merely resembles loopback
 * never makes a plain http URL acceptable, and a client that was accepted sends
 * the agent token only to an https origin or to this machine.
 *
 * Fixed bugs this covers:
 * - CHANGELOG 2.1.0 "Fixed: the TypeScript SDK accepts `http://[::1]` for local
 *   development": the loopback check compared the hostname with `::1`, but a
 *   parsed URL keeps the brackets, so `http://[::1]:3456` was refused.
 * - 41e9243 HTTPS is required for any base URL that is not loopback, so the
 *   agent token is never sent in plaintext to a remote host.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import fc from 'fast-check';
import { Cred, CredError } from '../index';
import {
  NO_DECORATION,
  anyLetterCase,
  assembleBaseUrl,
  baseUrlDecoration,
  jsonResponse,
  loopbackHost,
  remoteHost,
  thrownBy,
} from './sdk-property-helpers';

const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

const TOKEN = 'cred_at_base_url_property';

const scheme = fc.oneof(anyLetterCase('http'), anyLetterCase('https'));

const hostOfEitherKind = fc.oneof(
  loopbackHost.map((host) => ({ host, loopback: true })),
  remoteHost.map((host) => ({ host, loopback: false })),
);

/** Where a request really goes: the WHATWG parse of the URL handed to fetch, which is what fetch itself does. */
function isProtectedDestination(requestUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return true;
  }
  if (parsed.protocol === 'https:') return true;
  return parsed.hostname === 'localhost' || /^127\.\d+\.\d+\.\d+$/.test(parsed.hostname) || parsed.hostname === '[::1]';
}

/** Characters that URL parsers strip, fold or reinterpret, spliced into an otherwise structured URL. */
const noise = fc.constantFrom('\t', '\n', '\r', ' ', '\\', '/', '@', ':', '#', '?', '%00', '%2F', '%40', '.', '。', '．');

const noisyBaseUrl = fc
  .tuple(scheme, hostOfEitherKind, baseUrlDecoration, fc.array(fc.tuple(fc.nat(), noise), { maxLength: 3 }))
  .map(([urlScheme, target, decoration, splices]) => {
    let url = assembleBaseUrl(urlScheme, target.host, decoration);
    for (const [position, text] of splices) {
      const at = position % (url.length + 1);
      url = url.slice(0, at) + text + url.slice(at);
    }
    return url;
  });

const anyBaseUrl = fc.oneof(
  noisyBaseUrl,
  fc.webUrl({ validSchemes: ['http', 'https'], withQueryParameters: true, withFragments: true }),
  fc.string({ minLength: 1 }),
);

beforeEach(() => {
  mockFetch.mockReset();
});

describe('Cred base URL acceptance', () => {
  it('accepts a base URL exactly when its scheme is https or its host is this machine', () => {
    fc.assert(
      fc.property(scheme, hostOfEitherKind, baseUrlDecoration, (urlScheme, target, decoration) => {
        const baseUrl = assembleBaseUrl(urlScheme, target.host, decoration);
        const error = thrownBy(() => new Cred({ agentToken: TOKEN, baseUrl }));
        if (urlScheme.toLowerCase() === 'https' || target.loopback) {
          expect(error, baseUrl).toBeUndefined();
        } else {
          expect(error, baseUrl).toBeInstanceOf(CredError);
          expect((error as CredError).code).toBe('invalid_config');
          expect((error as CredError).message).toContain('HTTPS');
        }
      }),
      {
        examples: [
          ['http', { host: '[::1]', loopback: true }, { ...NO_DECORATION, port: ':3456' }],
          ['http', { host: '127.0.0.1', loopback: true }, { ...NO_DECORATION, port: ':3456' }],
          ['http', { host: 'localhost', loopback: true }, { ...NO_DECORATION, port: ':3456' }],
          ['http', { host: 'remote.example.com', loopback: false }, NO_DECORATION],
          ['http', { host: 'localhost.evil.com', loopback: false }, NO_DECORATION],
          ['http', { host: '127.0.0.1.evil.com', loopback: false }, NO_DECORATION],
          ['http', { host: 'notlocalhost', loopback: false }, NO_DECORATION],
          ['http', { host: 'localhostx', loopback: false }, NO_DECORATION],
          ['http', { host: '[::11]', loopback: false }, NO_DECORATION],
          ['http', { host: 'evil.com', loopback: false }, { ...NO_DECORATION, userinfo: 'localhost@' }],
          ['http', { host: 'evil.com', loopback: false }, { ...NO_DECORATION, userinfo: '127.0.0.1:80@', path: '/localhost' }],
        ],
      },
    );
  });

  it('sends the agent token only to an https origin or to this machine, for any base URL it accepts', async () => {
    await fc.assert(
      fc.asyncProperty(anyBaseUrl, async (baseUrl) => {
        mockFetch.mockReset();
        mockFetch.mockResolvedValue(jsonResponse(200, { connections: [] }));
        let client: Cred;
        try {
          client = new Cred({ agentToken: TOKEN, baseUrl });
        } catch (error) {
          expect(error, baseUrl).toBeInstanceOf(CredError);
          expect((error as CredError).code).toBe('invalid_config');
          return;
        }
        await client.getUserConnections('user-1').catch(() => undefined);
        expect(mockFetch).toHaveBeenCalledTimes(1);
        for (const [requestUrl, init] of mockFetch.mock.calls as Array<[string, { headers: Record<string, string> }]>) {
          expect(init.headers.Authorization).toBe(`Bearer ${TOKEN}`);
          expect(isProtectedDestination(String(requestUrl)), `${JSON.stringify(baseUrl)} sent the token to ${String(requestUrl)}`).toBe(true);
        }
      }),
      {
        examples: [
          ['http://[::1]:3456'],
          ['https://cred.example.com/'],
          ['http://localhost@evil.com'],
          ['http://localhost.evil.com'],
          ['http://notlocalhost:3456'],
          ['http://[::11]'],
          ['http://localhostx/'],
          ['http://127.0.0.1.evil.com:3456/'],
          ['http://evil.com#@localhost'],
          ['http://evil.com\\@localhost'],
          ['http://[::1]@evil.com/'],
          ['http://remote.example.com'],
        ],
      },
    );
  });
});
