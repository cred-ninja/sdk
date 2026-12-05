/**
 * Notion OAuth Adapter
 *
 * Quirks handled:
 * - Token exchange and refresh use Basic authentication and JSON
 * - Refresh can rotate both tokens, and expiry may be absent
 * - No PKCE support
 * - Response includes owner.user object (preserved as-is)
 */

import { BaseServiceAdapter } from './base.js';
import type {
  TokenResponse,
  RefreshResponse,
  ExchangeCodeParams,
  RefreshTokenParams,
  RevokeTokenParams,
} from '../types.js';
import { OAuthTokenError, oauthErrorCode, readErrorBody, type OAuthTokenOperation } from '../errors.js';

export class NotionAdapter extends BaseServiceAdapter {
  readonly slug = 'notion';
  readonly authorizationUrl = 'https://api.notion.com/v1/oauth/authorize';
  readonly tokenUrl = 'https://api.notion.com/v1/oauth/token';
  readonly revocationUrl = null;

  readonly scopeSeparator = ' ';
  readonly supportsPkce = false;

  async exchangeCodeForTokens(params: ExchangeCodeParams): Promise<TokenResponse> {
    const { data, status } = await this.requestTokens(params, 'exchange', {
      grant_type: 'authorization_code',
      code: params.code,
      redirect_uri: params.redirectUri,
    });
    return this.finishTokenResponse(data, status);
  }

  async refreshAccessToken(params: RefreshTokenParams): Promise<RefreshResponse> {
    const { data, status } = await this.requestTokens(params, 'refresh', {
      grant_type: 'refresh_token',
      refresh_token: params.refreshToken,
    });
    const refreshed = this.finishRefreshResponse(data, status);
    if (!refreshed.access_token) {
      throw new OAuthTokenError('Notion token refresh returned no access token', { status, operation: 'refresh' });
    }
    return refreshed;
  }

  private async requestTokens(
    params: Pick<ExchangeCodeParams, 'clientId' | 'clientSecret'>,
    operation: OAuthTokenOperation,
    body: Record<string, string>,
  ): Promise<{ data: Record<string, unknown>; status: number }> {
    const basicAuth = Buffer.from(`${params.clientId}:${params.clientSecret}`).toString('base64');

    const response = await fetch(this.tokenUrl, {
      method: 'POST',
      ...(operation === 'refresh' ? { redirect: 'error' } : {}),
      headers: {
        'Authorization': `Basic ${basicAuth}`,
        'Content-Type': 'application/json',
        'Notion-Version': '2022-06-28',
      },
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const errorBody = await readErrorBody(response);
      const notionCode = typeof errorBody === 'object' && errorBody !== null && 'code' in errorBody
        ? oauthErrorCode({ error: errorBody.code })
        : undefined;
      const statusText = operation === 'exchange' ? ` ${response.statusText}` : '';
      throw new OAuthTokenError(`Notion token ${operation} failed: ${response.status}${statusText}`, {
        status: response.status,
        error: oauthErrorCode(errorBody) ?? notionCode,
        operation,
      });
    }

    const data: unknown = await response.json().catch(() => undefined);
    if (typeof data !== 'object' || data === null || Array.isArray(data)) {
      throw new OAuthTokenError(`Notion token ${operation} returned an invalid response`, { status: response.status, operation });
    }
    return { data: { ...data }, status: response.status };
  }

  protected normalizeTokenResponse(data: Record<string, unknown>): TokenResponse {
    return {
      ...this.normalizeRefreshResponse(data),
      scope: undefined,
      token_type: 'Bearer',
    };
  }

  protected normalizeRefreshResponse(data: Record<string, unknown>): RefreshResponse {
    return {
      access_token: typeof data.access_token === 'string' ? data.access_token : '',
      expires_in: typeof data.expires_in === 'number' ? data.expires_in : undefined,
      refresh_token: typeof data.refresh_token === 'string' && data.refresh_token !== '' ? data.refresh_token : undefined,
    };
  }

  async revokeToken(_params: RevokeTokenParams): Promise<void> {
    return;
  }
}
