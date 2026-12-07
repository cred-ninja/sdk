import type { BetaManagedAgentsCredential, CredentialCreateParams, CredentialUpdateParams } from '@anthropic-ai/sdk/resources/beta/vaults/credentials';
import { exactScopes } from './authority.js';
import { ManagedAgentsError, type BCloudAuthority, type BCloudTarget, type CredentialAuthority, type InitialBCloudTarget } from './types.js';

const cloudPath = '/exercise/managed-agents-cloud';

function parseProxyUrl(value: string) {
  const url = URL.parse(value);
  if (!url || url.protocol !== 'https:' || value !== `${url.origin}${cloudPath}` || url.port
    || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(url.hostname)) return null;
  return url;
}

export function cloudDestination({ issuer, secretName }: Pick<InitialBCloudTarget, 'secretName'> & { issuer: BCloudTarget['issuer'] }) {
  const url = parseProxyUrl(issuer.proxyUrl);
  if (!url || !/^[A-Z_][A-Z0-9_]{0,127}$/.test(secretName)) throw new ManagedAgentsError('invalid_configuration');
  return { proxyUrl: url.href, hostname: url.hostname };
}

export function cloudContext(authority: CredentialAuthority, target: BCloudTarget) {
  const { delegationId, provider } = authority;
  const { expectedSessionId } = target;
  if (!validSessionId(expectedSessionId)
    || !delegationId || provider !== 'notion') throw new ManagedAgentsError('invalid_configuration');
  return { request: { ...authority, provider, delegationId, expectedSessionId } satisfies BCloudAuthority, ...cloudDestination(target) };
}

export function validSessionId(value: unknown): value is string {
  return typeof value === 'string' && /^sesn_[A-Za-z0-9]{1,128}$/.test(value);
}

export async function mintCloudToken(target: BCloudTarget, request: BCloudAuthority & { expiresBy: number }) {
  let result: unknown;
  try {
    result = await target.issuer.mint(request);
  } catch {
    throw new ManagedAgentsError('issuer_denied');
  }
  if (!result || typeof result !== 'object' || !('accessToken' in result)
    || typeof result.accessToken !== 'string' || !/^cred_mac_(?!pre_)[A-Za-z0-9_.-]+$/.test(result.accessToken)
    || !('expiresAt' in result) || typeof result.expiresAt !== 'number' || !Number.isSafeInteger(result.expiresAt)
    || result.expiresAt <= Date.now() || result.expiresAt > request.expiresBy
    || !('subject' in result) || result.subject !== request.subject
    || !('provider' in result) || result.provider !== request.provider
    || !('agentId' in result) || result.agentId !== request.agentId
    || !('permissionId' in result) || result.permissionId !== request.permissionId
    || !('delegationId' in result) || result.delegationId !== request.delegationId
    || !('expectedSessionId' in result) || result.expectedSessionId !== request.expectedSessionId
    || ('requireSessionCorrelation' in result ? result.requireSessionCorrelation : undefined) !== request.requireSessionCorrelation
    || !('scopes' in result) || !Array.isArray(result.scopes) || !exactScopes(result.scopes, request.scopes)) {
    throw new ManagedAgentsError('issuer_authority_mismatch');
  }
  return { access_token: result.accessToken, expiresAt: result.expiresAt };
}

export function matchesCloudPolicy({ auth }: BetaManagedAgentsCredential, hostname: string): boolean {
  return auth.type === 'environment_variable'
    && auth.injection_location?.header === true && auth.injection_location.body === false
    && auth.networking?.type === 'limited' && Array.isArray(auth.networking.allowed_hosts)
    && auth.networking.allowed_hosts.length === 1 && auth.networking.allowed_hosts[0] === hostname;
}

export function cloudCredentialAuth(secretName: string, hostname: string, secretValue: string) {
  const update = {
    type: 'environment_variable',
    secret_value: secretValue,
    networking: { type: 'limited', allowed_hosts: [hostname] },
    injection_location: { header: true, body: false },
  } satisfies CredentialUpdateParams['auth'];
  const create = { ...update, secret_name: secretName } satisfies CredentialCreateParams['auth'];
  return { create, update };
}

export type CloudExerciseResult = { admission_id: string } & (
  | { state: 'reserved' | 'unresolved' | 'cancelled' }
  | { state: 'finalized'; provider_status: number; bot?: { id: string }; withheld?: true }
);

/** Exercise the approved operation with the opaque value Anthropic supplies in the sandbox. */
export function createManagedAgentsCloudClient(options: {
  proxyUrl: string;
  placeholder: string;
  sessionId?: string;
  fetch?: typeof fetch;
}) {
  const { placeholder, sessionId, fetch: fetcher = fetch } = options;
  const url = parseProxyUrl(options.proxyUrl);
  if (!url || typeof placeholder !== 'string' || !/^[\x21-\x7e]{1,8192}$/.test(placeholder)
    || (sessionId !== undefined && !validSessionId(sessionId))) {
    throw new ManagedAgentsError('invalid_configuration');
  }
  const endpoint = url.href;
  return {
    async getNotionBot({ admissionId, lookup }: { admissionId: string; lookup?: boolean }): Promise<CloudExerciseResult> {
      try {
        const reply = await fetcher(endpoint, {
          method: 'POST', redirect: 'error', signal: AbortSignal.timeout(20_000),
          headers: {
            'Content-Type': 'application/json', Authorization: `Bearer ${placeholder}`,
            ...(sessionId === undefined ? {} : { 'Cred-Managed-Session-Id': sessionId }),
          },
          body: JSON.stringify({ operation: 'notion.bot.get', admission_id: admissionId, ...(lookup ? { lookup: true } : {}) }),
        });
        if (!reply.ok) {
          await reply.body?.cancel();
          throw new Error();
        }
        const result: unknown = await reply.json();
        if (!result || typeof result !== 'object' || !('admission_id' in result) || result.admission_id !== admissionId
          || !('state' in result)) throw new Error();
        const { state } = result;
        if (state === 'unresolved' || state === 'reserved' || state === 'cancelled') return { admission_id: admissionId, state };
        if (state !== 'finalized' || !('provider_status' in result) || typeof result.provider_status !== 'number') throw new Error();
        const exercise: CloudExerciseResult = { admission_id: admissionId, state, provider_status: result.provider_status };
        const bot = 'bot' in result ? result.bot : undefined;
        if (bot !== undefined) {
          if (!bot || typeof bot !== 'object' || !('id' in bot) || typeof bot.id !== 'string'
            || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(bot.id)) throw new Error();
          exercise.bot = { id: bot.id };
        }
        if ('withheld' in result && result.withheld === true) exercise.withheld = true;
        return exercise;
      } catch {
        throw new ManagedAgentsError('cloud_exercise_failed');
      }
    },
  };
}
