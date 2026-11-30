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

  console.log(`Delegated token expires in ${delegated.expiresIn}s`);
  console.log(`Signature-Agent directory: ${new URL('/.well-known/http-message-signatures-directory', baseUrl).toString()}`);
  console.log('Use @credninja/mcp cred_use to send the actual signed outbound request.');
  console.log('This example focuses on the Cred-native identity + delegation setup.');
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
