# sdk-webhook-signer

HMAC-SHA256 webhook signature generator/verifier with timestamp-tolerance replay protection and secret rotation. A TypeScript package for TypeScript SDK primitives, auth, telemetry, and developer tooling that runs locally, with a test suite designed to pass completely offline.

## Problem

Webhook receivers must authenticate payloads and reject replays. This signer binds `timestamp.payload` under HMAC-SHA256 and verifies in constant time across rotated secrets.

## Quickstart

1. Install:

```bash
npm install
```

2. Use it:

```ts
import { signPayload, verifySignature } from './src/index';
const header = signPayload(body, secret, Math.floor(Date.now() / 1000));
```

3. Run checks:

```bash
npm run lint && npm test && npm run build
```

## Architecture

Headers carry `t=<unix>,v1=<hex>`. Verification re-signs the payload, compares with `timingSafeEqual`, and rejects timestamps outside the tolerance window; multiple secrets support rotation.

## Usage

```ts
const valid = verifySignature(rawBody, req.headers['x-signature'], process.env.WEBHOOK_SECRETS?.split(',') ?? []);
```

## License

Apache-2.0. See [LICENSE](LICENSE).
