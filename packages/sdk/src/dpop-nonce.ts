/** Read the resource-server challenge emitted before a brokered call runs. */
export function dpopChallengeNonce(response: Response): string | null {
  if (response.status !== 401 || response.redirected) return null;
  const nonce = response.headers?.get('DPoP-Nonce');
  // RFC 9449 NQCHAR, excluding comma so coalesced nonce headers are rejected.
  if (!nonce || !/^[\x21\x23-\x2B\x2D-\x5B\x5D-\x7E]{1,1024}$/.test(nonce)) return null;
  const challenge = response.headers.get('WWW-Authenticate')?.match(/^DPoP[ \t]+(.+)$/i)?.[1];
  if (!challenge) return null;

  // A single DPoP challenge with auth-params. A quoted comma is part of its value.
  const params = /(?:^|,)[ \t]*([\w!#$%&'*+.^`|~-]+)[ \t]*=[ \t]*("[^"\\]*(?:\\.[^"\\]*)*"|[\w!#$%&'*+.^`|~-]+)[ \t]*/gy;
  let error: string | undefined;
  while (params.lastIndex < challenge.length) {
    const param = params.exec(challenge);
    if (!param) return null;
    if (param[1]?.toLowerCase() === 'error') {
      if (error !== undefined) return null;
      error = param[2];
    }
  }
  return error === 'use_dpop_nonce' || error === '"use_dpop_nonce"' ? nonce : null;
}
