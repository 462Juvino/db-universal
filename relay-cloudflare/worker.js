// DB Universal — relay WSS/443 (Cloudflare Workers + Durable Objects).
//
// Caminho reserva que atravessa qualquer NAT: os dois PCs conectam
// PRA FORA neste servidor (WebSocket sobre TLS, porta 443) e ele só
// repassa bytes entre eles. Não guarda arquivo, não vê conteúdo
// útil (a conversa é o protocolo assinado do DB, conferido de
// ponta a ponta pelos nós) e não consegue forjar nada: a entrada
// exige assinatura Ed25519 da conta, e node_id = SHA-256 da chave.
//
// Plano Workers Free (sem cartão): 100 mil pedidos/dia e teto
// diário de duração — por isso há tetos duros aqui (sessão, bytes,
// tempo, conexões por nó). Estourou o teto do dia, o relay para
// até o dia seguinte; nunca vira cobrança no plano Free.
//
// Protocolo (primeira mensagem de texto = autenticação assinada,
// mesmo formato do relay clássico do DB):
//   {"kind":"wss-register","node_id","public_key","extra":"",
//    "issued_at","signature"}  -> presença; recebe wss-incoming
//   {"kind":"wss-connect", ..., "extra":"<node_id destino>"}
//   {"kind":"wss-accept",  ..., "extra":"<sessão>"}
// Resposta: {"kind":"wss-ok"} ou {"kind":"wss-error","error":...}.
// Depois do wss-ok, mensagens binárias são a conversa do DB.

const SESSION_MAX_BYTES = 512 * 1024 * 1024;
const SESSION_MAX_MS = 30 * 60 * 1000;
const CONNECT_WAIT_MS = 20 * 1000;
const MAX_SESSIONS_PER_NODE = 16;
const AUTH_WINDOW_SECS = 600;

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || /[^0-9a-f]/.test(hex)) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  return bytes;
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Confere a autenticação assinada. Devolve {nodeId, extra} ou null.
async function verifyAuth(text, expectedKinds) {
  let msg;
  try {
    msg = JSON.parse(text);
  } catch {
    return null;
  }
  if (!expectedKinds.includes(msg.kind)) return null;
  const { kind, node_id, public_key, extra, issued_at, signature } = msg;
  if (typeof node_id !== "string" || !/^[0-9a-f]{64}$/.test(node_id)) return null;
  if (typeof extra !== "string" || extra.length > 128) return null;
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isInteger(issued_at) || issued_at > now + 120 || issued_at + AUTH_WINDOW_SECS < now) {
    return null;
  }
  const keyBytes = hexToBytes(public_key);
  const sigBytes = hexToBytes(signature);
  if (!keyBytes || keyBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) return null;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", keyBytes));
  if (bytesToHex(digest) !== node_id) return null;
  const payload = new TextEncoder().encode(
    `DB-RELAY/1\n${kind}\n${node_id}\n${extra}\n${issued_at}`
  );
  try {
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, [
      "verify",
    ]);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, payload);
    return ok ? { kind, nodeId: node_id, extra } : null;
  } catch {
    return null;
  }
}

export class RelayRoom {
  constructor(state) {
    this.state = state;
    this.registered = null; // WebSocket de presença do dono da sala
    this.pending = new Map(); // sessão -> {socket, timer, bytes, startedAt}
    this.sessions = new Set(); // sessões ativas (pares ligados)
  }

  async fetch(request) {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("DB Universal relay", { status: 200 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    // Primeira mensagem: autenticação assinada (com prazo).
    const auth = await new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), 10000);
      server.addEventListener("message", function onFirst(event) {
        if (typeof event.data !== "string") return;
        clearTimeout(timer);
        server.removeEventListener("message", onFirst);
        verifyAuth(event.data, ["wss-register", "wss-connect", "wss-accept"]).then(resolve);
      });
      server.addEventListener("close", () => {
        clearTimeout(timer);
        resolve(null);
      });
    });
    if (!auth) {
      try {
        server.send(JSON.stringify({ kind: "wss-error", error: "autenticação recusada" }));
        server.close(1008, "auth");
      } catch {}
      return new Response(null, { status: 101, webSocket: client });
    }
    if (auth.kind === "wss-register") this.handleRegister(server, auth);
    else if (auth.kind === "wss-connect") this.handleConnect(server, auth);
    else this.handleAccept(server, auth);
    return new Response(null, { status: 101, webSocket: client });
  }

  sendJson(socket, value) {
    try {
      socket.send(JSON.stringify(value));
    } catch {}
  }

  handleRegister(socket, auth) {
    // Presença nova substitui a antiga (programa reabriu).
    if (this.registered) {
      try {
        this.registered.close(1000, "substituído");
      } catch {}
    }
    this.registered = socket;
    this.sendJson(socket, { kind: "wss-ok" });
    socket.addEventListener("close", () => {
      if (this.registered === socket) this.registered = null;
    });
    socket.addEventListener("message", () => {
      // Presença não manda dados; ignora (anti-abuso de banda).
    });
  }

  handleConnect(socket, auth) {
    // Quem chama já foi roteado pra sala do destino (extra = dono).
    if (!this.registered) {
      this.sendJson(socket, {
        kind: "wss-error",
        error: "computador não está no caminho reserva agora",
      });
      try {
        socket.close(1000, "offline");
      } catch {}
      return;
    }
    if (this.pending.size + this.sessions.size >= MAX_SESSIONS_PER_NODE) {
      this.sendJson(socket, { kind: "wss-error", error: "ajudante ocupado, tente de novo" });
      try {
        socket.close(1000, "busy");
      } catch {}
      return;
    }
    const session = crypto.randomUUID().replace(/-/g, "");
    const entry = { socket, bytes: 0, startedAt: Date.now(), timer: null };
    entry.timer = setTimeout(() => {
      this.pending.delete(session);
      this.sendJson(socket, { kind: "wss-error", error: "o outro computador não respondeu" });
      try {
        socket.close(1000, "timeout");
      } catch {}
    }, CONNECT_WAIT_MS);
    this.pending.set(session, entry);
    socket.addEventListener("close", () => {
      const current = this.pending.get(session);
      if (current) {
        clearTimeout(current.timer);
        this.pending.delete(session);
      }
    });
    this.sendJson(this.registered, { kind: "wss-incoming", session });
  }

  handleAccept(socket, auth) {
    const entry = this.pending.get(auth.extra);
    if (!entry) {
      this.sendJson(socket, { kind: "wss-error", error: "chamada expirada" });
      try {
        socket.close(1000, "expired");
      } catch {}
      return;
    }
    this.pending.delete(auth.extra);
    clearTimeout(entry.timer);
    const caller = entry.socket;
    const session = { bytes: 0, startedAt: Date.now() };
    this.sessions.add(session);
    this.sendJson(caller, { kind: "wss-ok" });
    this.sendJson(socket, { kind: "wss-ok" });
    const pipe = (from, to) => {
      from.addEventListener("message", (event) => {
        if (typeof event.data === "string") return; // conversa é binária
        const size = event.data.byteLength ?? event.data.length ?? 0;
        session.bytes += size;
        if (
          session.bytes > SESSION_MAX_BYTES ||
          Date.now() - session.startedAt > SESSION_MAX_MS
        ) {
          try {
            from.close(1000, "limite da sessão");
          } catch {}
          try {
            to.close(1000, "limite da sessão");
          } catch {}
          return;
        }
        try {
          to.send(event.data);
        } catch {}
      });
      from.addEventListener("close", () => {
        this.sessions.delete(session);
        try {
          to.close(1000, "fim da conversa");
        } catch {}
      });
    };
    pipe(caller, socket);
    pipe(socket, caller);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/ws") {
      return new Response("DB Universal — caminho reserva (relay WSS).", { status: 200 });
    }
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("esperado websocket", { status: 426 });
    }
    // A sala é escolhida pela autenticação (primeira mensagem).
    return handleUpgrade(request, env);
  },
};

async function handleUpgrade(request, env) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  const first = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), 10000);
    server.addEventListener("message", function onFirst(event) {
      if (typeof event.data !== "string") return;
      clearTimeout(timer);
      server.removeEventListener("message", onFirst);
      resolve(event.data);
    });
    server.addEventListener("close", () => {
      clearTimeout(timer);
      resolve(null);
    });
  });
  const auth = first
    ? await verifyAuth(first, ["wss-register", "wss-connect", "wss-accept"])
    : null;
  if (!auth) {
    try {
      server.send(JSON.stringify({ kind: "wss-error", error: "autenticação recusada" }));
      server.close(1008, "auth");
    } catch {}
    return new Response(null, { status: 101, webSocket: client });
  }
  const roomOwner = auth.kind === "wss-connect" ? auth.extra : auth.nodeId;
  if (!/^[0-9a-f]{64}$/.test(roomOwner)) {
    try {
      server.send(JSON.stringify({ kind: "wss-error", error: "destino inválido" }));
      server.close(1008, "target");
    } catch {}
    return new Response(null, { status: 101, webSocket: client });
  }
  const room = env.RELAY_ROOM.get(env.RELAY_ROOM.idFromName(roomOwner));
  // Entrega pra sala já autenticado: cabeçalho interno + primeira
  // mensagem refeita pelo pipe abaixo.
  const roomResponse = await room.fetch("https://relay.internal/ws", {
    headers: { Upgrade: "websocket" },
  });
  const roomSocket = roomResponse.webSocket;
  if (!roomSocket) {
    try {
      server.close(1011, "relay indisponível");
    } catch {}
    return new Response(null, { status: 101, webSocket: client });
  }
  roomSocket.accept();
  roomSocket.send(first); // a sala confere a assinatura de novo
  const pipe = (from, to) => {
    from.addEventListener("message", (event) => {
      try {
        to.send(event.data);
      } catch {}
    });
    from.addEventListener("close", () => {
      try {
        to.close(1000, "fim");
      } catch {}
    });
  };
  pipe(server, roomSocket);
  pipe(roomSocket, server);
  return new Response(null, { status: 101, webSocket: client });
}
