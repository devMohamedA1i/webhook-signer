import { createHmac, timingSafeEqual } from 'node:crypto';

export interface VerifyOptions {
  toleranceSeconds?: number;
  nowSeconds?: number;
}

function toBuffer(value: string | Buffer): Buffer {
  return Buffer.isBuffer(value) ? value : Buffer.from(value, 'utf8');
}

export function signPayload(payload: string | Buffer, secret: string, timestampSeconds: number): string {
  const hmac = createHmac('sha256', secret);
  hmac.update(`${timestampSeconds}.`);
  hmac.update(toBuffer(payload));
  return `t=${timestampSeconds},v1=${hmac.digest('hex')}`;
}

export function verifySignature(
  payload: string | Buffer,
  header: string,
  secrets: string | string[],
  options: VerifyOptions = {},
): boolean {
  const tolerance = options.toleranceSeconds ?? 300;
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const parts = new Map<string, string>();
  for (const chunk of header.split(',')) {
    const idx = chunk.indexOf('=');
    if (idx > 0) parts.set(chunk.slice(0, idx).trim(), chunk.slice(idx + 1).trim());
  }
  const timestamp = Number(parts.get('t'));
  const signature = parts.get('v1');
  if (!Number.isFinite(timestamp) || !signature) return false;
  if (Math.abs(now - timestamp) > tolerance) return false;
  const expectedList = (Array.isArray(secrets) ? secrets : [secrets]).map((secret) => {
    const hmac = createHmac('sha256', secret);
    hmac.update(`${timestamp}.`);
    hmac.update(toBuffer(payload));
    return hmac.digest('hex');
  });
  const sigBuf: Buffer = Buffer.from(signature, 'utf8');
  return expectedList.some((expected) => {
    const expectedBuf = Buffer.from(expected, 'utf8');
    return expectedBuf.length === sigBuf.length && timingSafeEqual(expectedBuf, sigBuf);
  });
}

export function generateEventId(prefix = 'evt'): string {
  const rand = Math.random().toString(36).slice(2, 10);
  return `${prefix}_${Date.now().toString(36)}${rand}`;
}
