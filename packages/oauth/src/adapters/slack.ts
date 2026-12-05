/**
 * Slack OAuth Adapter
 *
 * Quirks handled:
 * - Scopes are comma-separated
 * - Tokens do NOT expire — refresh not supported (throws)
 * - Revocation uses Bearer token auth (not client credentials)
 * - Token exchange returns nested authed_user.access_token for user tokens
 * - No PKCE support
 */

import { BaseServiceAdapter } from './base.js';
import type {
  TokenResponse,
  RefreshResponse,
  RefreshTokenParams,
  RevokeTokenParams,
} from '../types.js';

export class SlackAdapter extends BaseServiceAdapter {
  readonly slug = 'slack';
  readonly authorizationUrl = 'https://slack.com/oauth/v2/authorize';
  readonly tokenUrl = 'https://slack.com/api/oauth.v2.access';
  readonly revocationUrl = 'https://slack.com/api/auth.revoke';

  readonly scopeSeparator = ',';
  readonly supportsPkce = false;
  readonly supportsRefresh = false;

  protected normalizeTokenResponse(data: Record<string, unknown>): TokenResponse {
    const authedUser = data.authed_user as Record<string, unknown> | undefined;

    if (authedUser?.access_token) {
      return {
        access_token: String(authedUser.access_token),
        refresh_token: undefined,
        expires_in: undefined,
        scope: authedUser.scope ? String(authedUser.scope) : undefined,
        token_type: 'Bearer',
      };
    }

    return {
      access_token: String(data.access_token ?? ''),
      refresh_token: undefined,
      expires_in: undefined,
      scope: data.scope ? String(data.scope) : undefined,
      token_type: 'Bearer',
    };
  }

  async refreshAccessToken(_params: RefreshTokenParams): Promise<RefreshResponse> {
    throw new Error('Slack tokens do not expire and cannot be refreshed');
  }

  async revokeToken(params: RevokeTokenParams): Promise<void> {
    const response = await fetch(this.revocationUrl, {
      method: 'POST',
      redirect: params.onRevoked ? 'error' : 'follow',
      headers: {
        'Authorization': `Bearer ${params.token}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
    });

    if (!response.ok) {
      throw new Error(`Slack revocation request failed: ${response.status} ${response.statusText}`);
    }

    const data = await response.json() as Record<string, unknown>;

    if (!data.ok) {
      if (data.error !== 'token_revoked') {
        throw new Error(`Slack revocation failed: ${String(data.error ?? 'unknown')}`);
      }
    }
    if (response.status === 200 && data.ok === true && data.revoked === true && !('error' in data)) {
      params.onRevoked?.();
    }
  }
}
