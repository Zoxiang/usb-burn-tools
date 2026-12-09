# zusb-bridge Cloudflare signaling

Optional signaling service for zusb-bridge. It handles **only the part before
the direct P2P connection**:

1. The access side publishes its direct endpoint, keyed by `scrypt(code, salt)`.
2. The use side resolves that endpoint with the same pairing code.
3. The endpoint is authenticated with an HMAC derived from the code.
4. The use side then connects **directly** to the access side (WSS/TLS) and
   performs the normal mutual certificate verification. USB traffic never
   passes through Cloudflare.

The Worker also relays small, end-to-end encrypted signal messages
(AES-256-GCM) between the two sides. This is available for future NAT
traversal / WebRTC signaling; today it is used for diagnostics and tests.

```
[Access client] --register endpoint+hmac--> [Cloudflare Worker / Durable Object]
[Use client]   --lookup by code hash------>              |
[Use client]   <---- paired: endpoint+hmac --------------+
[Access client] <=========== direct WSS (USB/IP) ==========> [Use client]
```

## Security model

- The pairing code is **never sent** to Cloudflare. Both clients send only
  `scrypt(code, salt)` as the room id.
- `PAIR_SALT` is a public, stable salt returned by `GET /api/info`. It only
  slows precomputation; the code remains the secret.
- The access side registers `HMAC(HKDF(scrypt(code, salt), "endpoint"), endpoint)`.
  The use side verifies it, so a malicious signaling server cannot substitute a
  different access endpoint without failing verification.
- Signal payloads are encrypted by the clients with a key derived from the code
  and a Worker-generated session id; Cloudflare sees only ciphertext.
- The final direct connection still requires the pairing code and performs the
  mutual TLS fingerprint check described in the main README.

Cloudflare can see: the code hash, the access endpoint, connection metadata and
timing. It cannot see the pairing code or USB traffic.

## Deploy

Requirements: a free Cloudflare account and Node.js 18+.

```bash
cd cloudflare
npm install
npx wrangler login

# Stable public salt (hex). Keep it stable; changing it invalidates pairings.
openssl rand -hex 32 | npx wrangler secret put PAIR_SALT

npx wrangler deploy
```

The output gives the Worker URL, e.g.
`https://zusb-bridge-signal.<account>.workers.dev`. Check it:

```bash
curl https://zusb-bridge-signal.<account>.workers.dev/healthz
curl https://zusb-bridge-signal.<account>.workers.dev/api/info
```

For a team, deploy to the team's Cloudflare account. The service is
single-tenant per account; no shared infrastructure is used.

## Use with the client

Access side (the endpoint must be reachable from the use side; behind NAT,
forward the port or use a VPN):

```bash
zusb-bridge access \
  --signal-url https://zusb-bridge-signal.<account>.workers.dev \
  --public-endpoint 203.0.113.10:9443 \
  --share 1-1
```

Use side (no address needed; the code resolves it):

```bash
zusb-bridge use \
  --signal-url https://zusb-bridge-signal.<account>.workers.dev \
  --pair ABCD1234 --attach 1-1
```

The GUI has a **Cloudflare signaling URL** field on the use screen and in
settings. When it is set, the access address is optional.

Test a deployment without USB devices:

```bash
# Terminal 1 (access)
zusb-bridge signal --url https://zusb-bridge-signal.<account>.workers.dev \
  --role access --code ABCD1234 --endpoint 127.0.0.1:9443 --wait 60

# Terminal 2 (use) — prints the resolved endpoint
zusb-bridge signal --url https://zusb-bridge-signal.<account>.workers.dev \
  --role use --code ABCD1234
```

## Protocol

- `GET /api/info` → `{ "salt": "<hex>", "version": 1 }`
- `WSS /signal?role=access|use&hash=<scrypt(code,salt)>`
  - Access → Worker:
    `{ "type": "register", "endpoint": "host:port", "hmac": "<hex>",
       "endpoints": [{ "address": "host:port", "hmac": "<hex>", "kind": "lan|public" }] }`
  - Worker → access: `{ "type": "registered", "endpoint": "host:port", "endpoints": [...] }`
  - Worker → use:
    `{ "type": "paired", "sessionId": "<uuid>", "endpoint": "host:port", "hmac": "<hex>",
       "endpoints": [{ "address": "host:port", "hmac": "<hex>", "kind": "..." }] }`
  - Either side: `{ "type": "signal", "data": { "iv": "<base64>", "data": "<base64>" } }`
    (relayed verbatim to the other role; clients encrypt/decrypt)
  - Worker → peers: `{ "type": "peer_left", "role": "access|use" }`
  - Errors: `{ "type": "error", "code": "...", "message": "..." }`

A Durable Object (`Room`) is created per code hash. Only one access and one use
socket are active per room; a reconnecting access side replaces a stale socket.

The access side publishes every local address plus its public endpoint. Each
entry carries an HMAC derived from the pairing code; the use side verifies every
HMAC before using a candidate. The use side then probes the candidates in
parallel and prefers a same-subnet LAN route, then another private address, then
the public endpoint.

## Limitations

- **No NAT traversal.** Cloudflare only helps the use side discover the access
  endpoint. The access side still needs a reachable public endpoint (port
  forwarding, a public IP, or a VPN). WebRTC data channels are not implemented.
- The signaling service is unauthenticated by design: anyone who knows a valid
  pairing code can resolve that room's endpoint, but cannot complete the direct
  handshake or forge the endpoint HMAC without the code.
- Durable Object storage keeps only the registered endpoint and session id for
  the room; it is deleted when the access side disconnects.
