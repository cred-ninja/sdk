import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { createJtiReplayCache } from './delegation-grants.js';

const NONCE_LIFETIME_SECONDS = 60;

interface UseNonceBinding {
  path: '/api/v1/use' | '/exercise';
  ath: string;
  requestHash: string;
}

/** One process owns both the issuer key and the spent-nonce cache. */
export function createUseDpopNonce() {
  const key = randomBytes(32);
  const spent = createJtiReplayCache();

  function mac(value: string, { path, ath, requestHash }: UseNonceBinding): string {
    return createHmac('sha256', key).update(`${value}.${path}.${ath}.${requestHash}`).digest('base64url');
  }

  return {
    issue(binding: UseNonceBinding): string {
      const expires = Math.floor(Date.now() / 1000) + NONCE_LIFETIME_SECONDS;
      const value = `${expires}.${randomBytes(16).toString('base64url')}`;
      return `${value}.${mac(value, binding)}`;
    },
    consume(nonce: string | undefined, binding: UseNonceBinding): 'accepted' | 'required' | 'spent' {
      const parts = nonce?.match(/^(\d{1,12})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/);
      if (!parts || parts[0] !== nonce) return 'required';
      const expires = Number(parts[1]);
      if (expires <= Math.floor(Date.now() / 1000)) return 'required';
      const expected = mac(`${parts[1]}.${parts[2]}`, binding);
      if (!timingSafeEqual(Buffer.from(parts[3]!), Buffer.from(expected))) return 'required';
      return spent(parts[0], expires) ? 'spent' : 'accepted';
    },
  };
}
