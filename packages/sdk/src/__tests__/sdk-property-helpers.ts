/**
 * Shared pieces for the SDK property tests: a fetch response double in the
 * shape the cloud client reads, generators for the spellings of a base URL,
 * and small helpers for capturing a thrown value.
 */
import fc from 'fast-check';

/** A response in the shape `Cred` reads: `ok`, `status`, `headers.get` and `json`. */
export function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  const normalized = new Map(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value]));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name: string) => normalized.get(name.toLowerCase()) ?? null },
    json: async () => {
      if (body instanceof Error) throw body;
      return body;
    },
  };
}

/** What a synchronous call threw, or `undefined` when it returned. */
export function thrownBy(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  return undefined;
}

/** What an asynchronous call rejected with, or `undefined` when it resolved. */
export async function rejectionOf(run: () => Promise<unknown>): Promise<unknown> {
  try {
    await run();
  } catch (error) {
    return error;
  }
  return undefined;
}

/** The same text with each letter in upper or lower case. */
export function anyLetterCase(text: string): fc.Arbitrary<string> {
  return fc
    .array(fc.boolean(), { minLength: text.length, maxLength: text.length })
    .map((upper) => [...text].map((char, index) => (upper[index] ? char.toUpperCase() : char.toLowerCase())).join(''));
}

/** Hosts that are this machine: the three the client names, in the spellings a person types. */
export const loopbackHost: fc.Arbitrary<string> = fc.oneof(
  anyLetterCase('localhost'),
  fc.constant('127.0.0.1'),
  fc.constant('[::1]'),
  fc.constant('[0:0:0:0:0:0:0:1]'),
);

const hostLabel = fc.stringMatching(/^[a-z][a-z0-9]{0,7}$/);

/**
 * Hosts that are not this machine. Most are built to resemble loopback: a
 * loopback name as the leftmost label of somebody else's domain, a name that
 * only starts or only ends with `localhost`, and addresses one digit away
 * from a loopback address.
 */
export const remoteHost: fc.Arbitrary<string> = fc.oneof(
  {
    weight: 2,
    arbitrary: fc.constantFrom(
      'evil.com',
      'cred.example.com',
      '10.0.0.1',
      '192.168.0.10',
      '169.254.169.254',
      '128.0.0.1',
      '[::2]',
      '[::11]',
      '[1::1]',
      '[::127.0.0.1]',
      '[fe80::1]',
      '[2001:db8::1]',
    ),
  },
  { weight: 1, arbitrary: fc.domain() },
  {
    weight: 2,
    arbitrary: fc
      .tuple(fc.constantFrom('localhost', '127.0.0.1', 'LOCALHOST'), fc.domain())
      .map(([label, domain]) => `${label}.${domain}`),
  },
  { weight: 2, arbitrary: hostLabel.map((prefix) => `${prefix}localhost`) },
  { weight: 2, arbitrary: hostLabel.map((suffix) => `localhost${suffix}`) },
  { weight: 1, arbitrary: hostLabel.map((name) => `localhost-${name}.com`) },
);

/** The parts of a base URL other than its scheme and host, biased toward text that resembles loopback. */
export const baseUrlDecoration = fc.record({
  userinfo: fc.constantFrom('', '', 'user@', 'user:secret@', 'localhost@', 'localhost:3456@', '127.0.0.1@', '127.0.0.1:80@', '[::1]@'),
  port: fc.oneof(fc.constant(''), fc.integer({ min: 1, max: 65535 }).map((port) => `:${port}`)),
  path: fc.constantFrom('', '', '/', '/cred', '/cred/', '/localhost', '/127.0.0.1/', '/@localhost', '//localhost/'),
  query: fc.constantFrom('', '', '?x=1', '?host=localhost', '?@localhost', '?http://localhost/'),
  fragment: fc.constantFrom('', '', '#localhost', '#@localhost/', '#http://127.0.0.1'),
});

export type BaseUrlDecoration = { userinfo: string; port: string; path: string; query: string; fragment: string };

export const NO_DECORATION: BaseUrlDecoration = { userinfo: '', port: '', path: '', query: '', fragment: '' };

/** Assemble a base URL from its parts. */
export function assembleBaseUrl(scheme: string, host: string, parts: BaseUrlDecoration): string {
  return `${scheme}://${parts.userinfo}${host}${parts.port}${parts.path}${parts.query}${parts.fragment}`;
}
