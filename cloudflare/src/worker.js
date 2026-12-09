// zusb-bridge Cloudflare signaling Worker.
//
// Scope: rendezvous and encrypted signal relay BEFORE the direct P2P connection.
// USB traffic never passes through Cloudflare; after pairing, the use side
// connects directly to the access side's WSS endpoint.
//
// Pairing code privacy: clients send scrypt(code, salt) as the room id. The
// Worker never sees the code itself. The endpoint is authenticated with an
// HMAC derived from the code, so a compromised signaling server cannot
// substitute a different access endpoint.

const ACCESS = "access";
const USE = "use";
const HASH_RE = /^[0-9a-f]{64}$/;
const HMAC_RE = /^[0-9a-f]{64}$/i;
const MAX_ENDPOINT_LEN = 256;
const MAX_ENDPOINTS = 16;
const MAX_SIGNAL_BYTES = 64 * 1024;
const ENDPOINT_RE = /^[A-Za-z0-9._:[\]@%-]+$/;

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function pairedMessage(access, sessionId) {
  return {
    type: "paired",
    sessionId,
    endpoint: access.endpoint,
    hmac: access.hmac,
    endpoints: access.endpoints || [
      { address: access.endpoint, hmac: access.hmac, kind: "" },
    ],
  };
}

function validEndpoint(address, hmac, kind = "") {
  if (
    typeof address !== "string" ||
    !address ||
    address.length > MAX_ENDPOINT_LEN ||
    !ENDPOINT_RE.test(address) ||
    typeof hmac !== "string" ||
    !HMAC_RE.test(hmac)
  ) {
    return null;
  }
  return {
    address,
    hmac,
    kind: typeof kind === "string" ? kind.slice(0, 16) : "",
  };
}

function send(ws, message) {
  try {
    ws.send(JSON.stringify(message));
  } catch (_error) {
    // The socket is already closing; nothing useful to do.
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/healthz") {
      return new Response("ok\n", {
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }

    if (url.pathname === "/api/info") {
      if (!env.PAIR_SALT) {
        return json({ error: "PAIR_SALT is not configured" }, 500);
      }
      return json({ salt: env.PAIR_SALT, version: 1 });
    }

    if (url.pathname === "/signal") {
      const upgrade = (request.headers.get("upgrade") || "").toLowerCase();
      if (!upgrade.includes("websocket")) {
        return json({ error: "websocket upgrade required" }, 426);
      }
      const role = url.searchParams.get("role");
      const hash = url.searchParams.get("hash") || "";
      if (role !== ACCESS && role !== USE) {
        return json({ error: "invalid role" }, 400);
      }
      if (!HASH_RE.test(hash)) {
        return json({ error: "invalid hash" }, 400);
      }
      const id = env.ROOMS.idFromName(hash);
      return env.ROOMS.get(id).fetch(request);
    }

    return json({ error: "not found" }, 404);
  },
};

export class Room {
  constructor(state, env) {
    this.state = state;
    this.env = env;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const role = url.searchParams.get("role");
    if (role !== ACCESS && role !== USE) {
      return json({ error: "invalid role" }, 400);
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    const id = crypto.randomUUID();
    this.state.acceptWebSocket(server);
    server.serializeAttachment({ role, id });

    if (role === USE) {
      const otherUse = this.peers(USE).find((peer) => peer !== server);
      if (otherUse) {
        send(server, {
          type: "error",
          code: "ROOM_BUSY",
          message: "another use side is already connected",
        });
        try {
          server.close(4000, "room busy");
        } catch (_error) {}
        return new Response(null, { status: 101, webSocket: client });
      }
      const access = await this.state.storage.get("access");
      if (access) {
        const sessionId = await this.sessionId();
        send(server, pairedMessage(access, sessionId));
        this.notify(ACCESS, { type: "paired", sessionId });
      }
    }

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    let event;
    try {
      event = JSON.parse(message);
    } catch (_error) {
      send(ws, { type: "error", code: "BAD_JSON", message: "invalid JSON" });
      return;
    }
    const meta = ws.deserializeAttachment();
    const role = meta && meta.role;
    if (!event || typeof event.type !== "string") {
      send(ws, { type: "error", code: "BAD_REQUEST", message: "missing type" });
      return;
    }

    if (event.type === "ping") {
      send(ws, { type: "pong" });
      return;
    }

    if (event.type === "register") {
      if (role !== ACCESS) {
        send(ws, { type: "error", code: "FORBIDDEN", message: "only access can register" });
        return;
      }
      const endpoints = [];
      const seen = new Set();
      if (Array.isArray(event.endpoints)) {
        for (const item of event.endpoints) {
          if (!item || typeof item !== "object") continue;
          const candidate = validEndpoint(
            typeof item.address === "string" ? item.address.trim() : "",
            typeof item.hmac === "string" ? item.hmac.trim() : "",
            item.kind,
          );
          if (!candidate || seen.has(candidate.address)) continue;
          seen.add(candidate.address);
          endpoints.push(candidate);
          if (endpoints.length >= MAX_ENDPOINTS) break;
        }
      }
      if (endpoints.length === 0) {
        const primary = validEndpoint(
          typeof event.endpoint === "string" ? event.endpoint.trim() : "",
          typeof event.hmac === "string" ? event.hmac.trim() : "",
        );
        if (primary) endpoints.push(primary);
      }
      if (endpoints.length === 0) {
        send(ws, {
          type: "error",
          code: "BAD_ENDPOINT",
          message: "no valid endpoints or endpoint hmacs",
        });
        return;
      }
      const primary = endpoints[0];

      // Replace a stale access socket (e.g. reconnect after a network drop).
      for (const peer of this.peers(ACCESS)) {
        if (peer !== ws) {
          send(peer, { type: "replaced" });
          try {
            peer.close(4001, "replaced");
          } catch (_error) {}
        }
      }

      await this.state.storage.put("access", {
        endpoint: primary.address,
        hmac: primary.hmac,
        endpoints,
        id: meta.id,
        at: Date.now(),
      });
      send(ws, {
        type: "registered",
        endpoint: primary.address,
        endpoints,
      });

      const sessionId = await this.sessionId();
      const paired = pairedMessage({ endpoint: primary.address, hmac: primary.hmac, endpoints }, sessionId);
      for (const peer of this.peers(USE)) {
        send(peer, paired);
      }
      if (uses.length > 0) {
        send(ws, { type: "paired", sessionId });
      }
      return;
    }

    if (event.type === "signal") {
      if (!event.data || typeof event.data !== "object") {
        send(ws, {
          type: "error",
          code: "BAD_SIGNAL",
          message: "signal data must be an object",
        });
        return;
      }
      const payload = JSON.stringify({
        type: "signal",
        data: event.data,
      });
      if (payload.length > MAX_SIGNAL_BYTES) {
        send(ws, { type: "error", code: "TOO_LARGE", message: "signal too large" });
        return;
      }
      const target = role === ACCESS ? USE : ACCESS;
      for (const peer of this.peers(target)) {
        try {
          peer.send(payload);
        } catch (_error) {}
      }
      return;
    }

    send(ws, { type: "error", code: "UNKNOWN_TYPE", message: "unknown message type" });
  }

  async webSocketClose(ws) {
    const meta = ws.deserializeAttachment();
    if (!meta) return;
    if (meta.role === ACCESS) {
      const access = await this.state.storage.get("access");
      // Only clear the slot if this socket is still the registered access side.
      if (access && access.id === meta.id) {
        await this.state.storage.delete("access");
        this.notify(USE, { type: "peer_left", role: ACCESS });
      }
    } else {
      this.notify(ACCESS, { type: "peer_left", role: USE });
    }
  }

  async webSocketError(ws, error) {
    console.error("signaling socket error", error);
    try {
      ws.close(1011, "socket error");
    } catch (_error) {}
  }

  peers(role) {
    const result = [];
    for (const ws of this.state.getWebSockets()) {
      const meta = ws.deserializeAttachment();
      if (meta && meta.role === role) {
        result.push(ws);
      }
    }
    return result;
  }

  notify(role, message) {
    for (const ws of this.peers(role)) {
      send(ws, message);
    }
  }

  async sessionId() {
    let sessionId = await this.state.storage.get("sessionId");
    if (!sessionId) {
      sessionId = crypto.randomUUID();
      await this.state.storage.put("sessionId", sessionId);
    }
    return sessionId;
  }
}
