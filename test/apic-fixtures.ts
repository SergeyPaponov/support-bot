import assert from 'node:assert/strict';
import type { Fetch } from '../src/http.js';

// Synthetic credentials only. No request to this HTTPS origin leaves the mock.
export const apicAuthConfig = {
  APIC_TOKEN_URL: 'https://authentication.example/api/token',
  APIC_TOKEN_USERNAME: 'synthetic-apic-user', APIC_TOKEN_PASSWORD: 'synthetic-apic-password',
  APIC_TOKEN_REALM: 'provider/synthetic-idp', APIC_TOKEN_CLIENT_ID: 'synthetic-client-id',
  APIC_TOKEN_CLIENT_SECRET: 'synthetic-client-secret',
};
export const accessToken = 'synthetic-apic-credential';
export function mockApicAuthentication(fetcher: Fetch, token = accessToken, onAuth: () => void = () => {}): Fetch {
  return async (url, init) => {
    if (String(url) !== apicAuthConfig.APIC_TOKEN_URL) return fetcher(url, init);
    onAuth();
    assert.equal(init?.method, 'POST'); assert.equal(init.redirect, 'error');
    assert.deepEqual(JSON.parse(String(init.body)), { username: apicAuthConfig.APIC_TOKEN_USERNAME,
      password: apicAuthConfig.APIC_TOKEN_PASSWORD, realm: apicAuthConfig.APIC_TOKEN_REALM,
      client_id: apicAuthConfig.APIC_TOKEN_CLIENT_ID, client_secret: apicAuthConfig.APIC_TOKEN_CLIENT_SECRET, grant_type: 'password' });
    return Response.json({ access_token: token, token_type: 'Bearer', expires_in: 28800 });
  };
}
