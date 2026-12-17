import { describe, expect, it } from 'vitest';
import { signPayload, verifySignature } from '../src/index';

const SECRET = 'whsec_test_secret';

describe('webhook signing', () => {
  it('round-trips a valid signature', () => {
    const header = signPayload('{"ok":true}', SECRET, 1700000000);
    expect(verifySignature('{"ok":true}', header, SECRET, { nowSeconds: 1700000000 })).toBe(true);
  });

  it('rejects tampered payloads and wrong secrets', () => {
    const header = signPayload('{"ok":true}', SECRET, 1700000000);
    expect(verifySignature('{"ok":false}', header, SECRET, { nowSeconds: 1700000000 })).toBe(false);
    expect(verifySignature('{"ok":true}', header, 'other-secret', { nowSeconds: 1700000000 })).toBe(false);
  });

  it('enforces timestamp tolerance and supports rotation', () => {
    const header = signPayload('data', SECRET, 1700000000);
    expect(verifySignature('data', header, SECRET, { nowSeconds: 1700001000, toleranceSeconds: 300 })).toBe(false);
    expect(verifySignature('data', header, ['old-secret', SECRET], { nowSeconds: 1700000000 })).toBe(true);
    expect(verifySignature('data', 'garbage', SECRET, { nowSeconds: 1700000000 })).toBe(false);
  });
});
