import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../config.js';

const TOKEN = 'cred_at_YOUR_AGENT_TOKEN';
const BASE_URL = 'https://cred.example.com';

describe('cloud MCP startup', () => {
  afterEach(() => vi.unstubAllEnvs());

  it.each([
    ['http://remote.example.com', false],
    ['http://localhost:3456', false],
    [BASE_URL, true],
  ])('validates CRED_BASE_URL %s', (url, allowed) => {
    vi.stubEnv('CRED_MODE', 'cloud');
    vi.stubEnv('CRED_AGENT_TOKEN', TOKEN);
    vi.stubEnv('CRED_APP_CLIENT_ID', 'example-app');
    vi.stubEnv('CRED_BASE_URL', url);

    if (allowed) {
      expect(loadConfig([])).toMatchObject({ mode: 'cloud', baseUrl: url });
    } else {
      expect(() => loadConfig([])).toThrow(/must use HTTPS/);
    }
  });

  it.each([
    [0, 'example-app', 'Cred MCP server started in cloud API mode'],
    [1, '', 'CRED_APP_CLIENT_ID environment variable is required'],
  ])('keeps the agent token out of CLI diagnostics with exit code %i', (status, appClientId, message) => {
    const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));
    const result = spawnSync(process.execPath, [cli], {
      encoding: 'utf8',
      input: '',
      timeout: 10_000,
      env: {
        SystemRoot: process.env.SystemRoot,
        CRED_AGENT_TOKEN: TOKEN,
        CRED_APP_CLIENT_ID: appClientId,
        CRED_BASE_URL: BASE_URL,
      },
    });

    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(status);
    expect(result.stderr).toContain(message);
    expect(result.stderr).not.toContain(TOKEN);
  }, 15_000);
});
