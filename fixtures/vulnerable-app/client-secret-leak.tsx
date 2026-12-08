'use client';

export function SecretLeakWidget() {
  const authHeader = 'Bearer synthetic_client_token_123456';
  const testStripe = 'sk_test_syntheticExampleKey123456';
  return `${authHeader}:${testStripe}`;
}
