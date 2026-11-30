import { spawnSync } from 'node:child_process';
import { Cred } from '@credninja/sdk';

async function main() {
  const baseUrl = process.env.CRED_BASE_URL;
  if (!baseUrl) {
    throw new Error('Set CRED_BASE_URL to your Cred server URL');
  }

  const agentToken = process.env.CRED_AGENT_TOKEN;
  if (!agentToken) {
    throw new Error('Set CRED_AGENT_TOKEN to a valid Cred agent token');
  }

  const appClientId = process.env.CRED_APP_CLIENT_ID;
  if (!appClientId) {
    throw new Error('Set CRED_APP_CLIENT_ID to your Cred app client ID');
  }

  const cred = new Cred({ baseUrl, agentToken });
  const delegated = await cred.delegate({
    service: 'google',
    userId: 'default',
    appClientId,
    scopes: ['calendar.readonly'],
  });

  const targetUrl = 'https://www.googleapis.com/calendar/v3/calendars/primary/events';
  const result = spawnSync(
    'vestauth',
    [
      'agent',
      'curl',
      targetUrl,
      '-H',
      `Authorization: Bearer ${delegated.accessToken}`,
      '-H',
      'Accept: application/json',
    ],
    { stdio: 'inherit' }
  );

  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`vestauth agent curl exited with status ${result.status ?? 'unknown'}`);
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
