export async function readBoundedBrokerResponse(response: Response, secrets: readonly string[], maxBytes: number) {
  const { status, ok } = response;
  const contentType = status === 204 ? '' : 'application/json';
  let body: unknown = '';
  let responseBytes = 0;
  if (contentType) {
    const mediaType = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase();
    if (mediaType !== contentType) {
      void response.body?.cancel().catch(() => undefined);
      return null;
    }
    const reader = response.body?.getReader();
    if (!reader) return null;
    try {
      const chunks: Uint8Array[] = [];
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        responseBytes += value.byteLength;
        if (responseBytes > maxBytes) return null;
        chunks.push(value);
      }
      const raw = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, responseBytes));
      if (secrets.some((secret) => secret.length > 0 && raw.includes(secret))) return null;
      body = JSON.parse(raw);
    } catch {
      return null;
    } finally {
      void reader.cancel().catch(() => undefined);
    }
  }
  const payload = { status, ok, contentType, body };
  try {
    // Check the exact object to be returned, after JSON escape sequences have resolved.
    const serialized = JSON.stringify(payload);
    return secrets.some((secret) => secret.length > 0 && serialized.includes(secret)) ? null : { payload, responseBytes };
  } catch {
    return null;
  }
}
