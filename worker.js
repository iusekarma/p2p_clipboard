import { DurableObject } from "cloudflare:workers";

// End-to-end encrypted clipboard relay.
//
// The room secret lives only in the URL hash (never sent to the server). Browsers derive
// from it (PBKDF2) both an opaque room id and an AES-256-GCM key. The Worker just forwards
// ciphertext between the sockets in a room: it never sees room names, user names or clips.
//
// The only thing a room stores is two timestamps: when it last became empty, and the latest
// "everything before this moment has expired" cutoff. When a room stays empty for an hour,
// every device deletes its local copies of the messages from before that point.

const ROOM_ID_RE = /^[a-f0-9]{32}$/;
const PEER_RE = /^[a-z0-9]{8,32}$/;
const LEGACY_ROOM_RE = /^[a-z0-9-]{1,40}$/;
const MAX_MESSAGE = 1024 * 1024; // 1 MiB per relayed WebSocket message (clients send ~100 KB chunks)
const ROOM_EXPIRE_MS = 4 * 60 * 60 * 1000; // messages expire once a room has been empty this long
const LAST_SEEN_EVERY_MS = 5 * 60 * 1000;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/ws/")) {
      const roomId = url.pathname.slice(4);
      if (!ROOM_ID_RE.test(roomId)) return new Response("Invalid room", { status: 400 });
      if (request.headers.get("Upgrade") !== "websocket") {
        return new Response("Expected WebSocket", { status: 426 });
      }
      if (!PEER_RE.test(url.searchParams.get("peer") || "")) {
        return new Response("Invalid peer id", { status: 400 });
      }
      return env.ROOMS.get(env.ROOMS.idFromName("e2e:" + roomId)).fetch(request);
    }

    // Has this room expired? Lets devices clean up rooms they haven't opened in a while.
    if (url.pathname.startsWith("/status/")) {
      const roomId = url.pathname.slice(8);
      if (!ROOM_ID_RE.test(roomId)) return new Response("Invalid room", { status: 400 });
      return env.ROOMS.get(env.ROOMS.idFromName("e2e:" + roomId)).fetch(request);
    }

    // One-time import of clips stored in plaintext by the first (server-storage) version.
    if (url.pathname.startsWith("/legacy/")) {
      const name = decodeURIComponent(url.pathname.slice(8));
      if (!LEGACY_ROOM_RE.test(name)) return new Response("[]", { status: 400 });
      return env.ROOMS.get(env.ROOMS.idFromName(name)).fetch(request);
    }

    // Strict CSP: the page may only talk to this server, so nothing (not even an injected
    // image or script) can carry room keys or messages anywhere else.
    const wsOrigin = (url.protocol === "https:" ? "wss://" : "ws://") + url.host;
    const csp = [
      "default-src 'none'",
      "script-src 'unsafe-inline'",
      "style-src 'unsafe-inline'",
      "img-src 'self' blob: data:",
      "connect-src 'self' " + wsOrigin,
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join("; ");
    // Link previews need absolute URLs.
    return new Response(HTML.replaceAll("__ORIGIN__", url.origin), {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-cache",
        "referrer-policy": "no-referrer",
        "content-security-policy": csp,
        "x-content-type-options": "nosniff",
      },
    });
  },
};

export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    // Optional override (milliseconds), e.g. for testing: wrangler dev --var ROOM_EXPIRE_MS:10000
    this.expireMs = Number(env.ROOM_EXPIRE_MS) > 0 ? Number(env.ROOM_EXPIRE_MS) : ROOM_EXPIRE_MS;
  }

  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/legacy/")) {
      if (request.method === "POST") {
        await this.ctx.storage.deleteAll();
        await this.ctx.storage.deleteAlarm();
        return new Response("ok");
      }
      const clips = [...(await this.ctx.storage.list({ prefix: "clip:" })).values()];
      return Response.json(clips);
    }

    if (url.pathname.startsWith("/status/")) {
      const st = await this.expiryState(this.peers().length > 0);
      return Response.json({ online: this.peers().length, expiredBefore: st.expiredBefore, now: Date.now() },
        { headers: { "cache-control": "no-store" } });
    }

    const id = url.searchParams.get("peer");

    // Same peer id reconnecting (e.g. a duplicated tab): retire the old socket.
    for (const s of this.ctx.getWebSockets()) {
      const a = s.deserializeAttachment();
      if (a && a.id === id && !a.replaced) {
        s.serializeAttachment({ ...a, replaced: true });
        try { s.close(4000, "replaced"); } catch {}
      }
    }

    // Someone is joining: if the room had been empty long enough, record the expiry cutoff.
    const wasEmpty = this.peers().length === 0;
    const st = await this.expiryState(!wasEmpty);
    if (wasEmpty) {
      if (st.expiredBefore) await this.ctx.storage.put("expiredBefore", st.expiredBefore);
      await this.ctx.storage.delete("emptySince");
    }
    await this.touch(true);

    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ id });

    const peers = this.peers(server).map(({ a }) => a.id);
    server.send(JSON.stringify({ type: "welcome", id, peers, expiredBefore: st.expiredBefore, now: Date.now() }));
    this.broadcast(JSON.stringify({ type: "peer-join", id }), server);
    return new Response(null, { status: 101, webSocket: client });
  }

  // expiredBefore = latest time before which every message in this room counts as expired.
  async expiryState(occupied) {
    const m = await this.ctx.storage.get(["emptySince", "expiredBefore", "lastSeen"]);
    let expiredBefore = m.get("expiredBefore") || 0;
    if (!occupied) {
      // emptySince is missing if the runtime restarted without close events; fall back to lastSeen.
      const since = m.get("emptySince") || m.get("lastSeen") || 0;
      if (since && Date.now() - since >= this.expireMs) expiredBefore = Math.max(expiredBefore, since);
    }
    return { expiredBefore: expiredBefore || null };
  }

  async touch(force) {
    const now = Date.now();
    if (!force && now - (this.lastSeenWrite || 0) < LAST_SEEN_EVERY_MS) return;
    this.lastSeenWrite = now;
    await this.ctx.storage.put("lastSeen", now);
  }

  peers(exclude) {
    const out = [];
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === exclude || ws.readyState !== WebSocket.OPEN) continue;
      const a = ws.deserializeAttachment();
      if (a && !a.replaced) out.push({ ws, a });
    }
    return out;
  }

  broadcast(data, exclude) {
    for (const { ws } of this.peers(exclude)) {
      try { ws.send(data); } catch {}
    }
  }

  webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > MAX_MESSAGE) return;
    const me = ws.deserializeAttachment();
    if (!me || me.replaced) return;
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }
    if (msg.type !== "send" || typeof msg.data !== "string") return;

    this.touch(false);
    const out = JSON.stringify({ type: "msg", from: me.id, data: msg.data });
    if (typeof msg.to === "string") {
      const target = this.peers(ws).find(({ a }) => a.id === msg.to);
      if (target) try { target.ws.send(out); } catch {}
    } else {
      this.broadcast(out, ws);
    }
  }

  webSocketClose(ws, code) {
    try { ws.close(code === 1005 ? 1000 : code, "bye"); } catch {}
    this.leave(ws);
  }

  webSocketError(ws) {
    this.leave(ws);
  }

  leave(ws) {
    const a = ws.deserializeAttachment();
    if (!a || a.replaced) return;
    if (this.peers(ws).some((p) => p.a.id === a.id)) return;
    this.broadcast(JSON.stringify({ type: "peer-leave", id: a.id }), ws);
    if (this.peers(ws).length === 0) {
      const now = Date.now();
      this.ctx.storage.put({ emptySince: now, lastSeen: now });
    }
  }

  async alarm() {
    // Leftover from the first version: expire old server-stored clips.
    await this.ctx.storage.deleteAll();
  }
}

const HTML = String.raw`<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content">
<meta name="referrer" content="no-referrer">
<meta name="theme-color" content="#010102">
<title>P2P Board</title>
<meta name="description" content="Move text, code and photos between your devices. End-to-end encrypted in your browser.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="P2P Board">
<meta property="og:title" content="P2P Board">
<meta property="og:description" content="Move text, code and photos between your devices. End-to-end encrypted in your browser.">
<meta property="og:url" content="__ORIGIN__/">
<meta property="og:image" content="__ORIGIN__/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="P2P Board: move text and photos between your devices">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%235e6ad2'/%3E%3Cg transform='translate(6.4 6.4) scale(.8)' fill='none' stroke='%23fff' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='8' y='2' width='8' height='4' rx='1'/%3E%3Cpath d='M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2'/%3E%3C/g%3E%3C/svg%3E">
<style>
  :root, [data-theme="dark"] {
    --canvas: #010102; --s1: #0f1011; --s2: #141516; --s3: #18191a; --s4: #1e1f21;
    --line: #23252a; --line2: #34343a; --line3: #3e3e44;
    --ink: #f7f8f8; --ink2: #d0d6e0; --ink3: #8a8f98; --ink4: #62666d;
    --primary: #5e6ad2; --primary-hover: #828fff; --primary-press: #5e69d1; --on-primary: #fff;
    --success: #27a644; --danger: #eb5757;
    --mine: color-mix(in srgb, #5e6ad2 22%, #0f1011); --mine-line: color-mix(in srgb, #5e6ad2 38%, #23252a);
    --code-bg: #08090a; --overlay: rgba(0, 0, 0, .72); --edge: rgba(255, 255, 255, .04);
    --tk-kw: #a3a9f9; --tk-str: #94d3a2; --tk-num: #e7b17c; --tk-com: #62666d; --tk-fn: #8fc1ff;
    --tk-type: #d6a6f5; --tk-attr: #8fc1ff; --tk-tag: #a3a9f9; --tk-meta: #8a8f98;
    color-scheme: dark;
  }
  [data-theme="light"] {
    --canvas: #fbfbfc; --s1: #ffffff; --s2: #f5f6f7; --s3: #eff0f2; --s4: #e8e9ec;
    --line: #e5e6ea; --line2: #d6d8dd; --line3: #c8cbd1;
    --ink: #0f1011; --ink2: #3c4149; --ink3: #6b6f76; --ink4: #9b9ea4;
    --primary: #5e6ad2; --primary-hover: #6e7ae0; --primary-press: #4f5bc4; --on-primary: #fff;
    --success: #1f8a38; --danger: #d64545;
    --mine: color-mix(in srgb, #5e6ad2 12%, #ffffff); --mine-line: color-mix(in srgb, #5e6ad2 28%, #e5e6ea);
    --code-bg: #f6f7f9; --overlay: rgba(15, 16, 17, .45); --edge: rgba(255, 255, 255, 0);
    --tk-kw: #5e6ad2; --tk-str: #2f7d3f; --tk-num: #b25d16; --tk-com: #9b9ea4; --tk-fn: #1f6fc5;
    --tk-type: #8b3fc2; --tk-attr: #1f6fc5; --tk-tag: #5e6ad2; --tk-meta: #6b6f76;
    color-scheme: light;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    margin: 0; background: var(--canvas); color: var(--ink);
    font: 400 14px/1.5 "Inter", "SF Pro Text", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    letter-spacing: -0.05px; -webkit-font-smoothing: antialiased; -webkit-tap-highlight-color: transparent;
  }
  .mono, code, pre, kbd { font-family: "JetBrains Mono", "Geist Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
  button, input, textarea, select { font: inherit; color: inherit; letter-spacing: inherit; }
  button { cursor: pointer; }
  a { color: var(--primary-hover); text-decoration: none; }
  [data-theme="light"] a { color: var(--primary); }
  a:hover { text-decoration: underline; }
  :focus-visible { outline: 2px solid color-mix(in srgb, var(--primary-focus, #5e69d1) 50%, transparent); outline-offset: 2px; }
  .hidden { display: none !important; }
  svg.i { width: 16px; height: 16px; flex: none; stroke: currentColor; fill: none; stroke-width: 1.75; stroke-linecap: round; stroke-linejoin: round; }

  /* ---------- Buttons & inputs ---------- */
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px; height: 32px; padding: 0 12px;
    border-radius: 8px; border: 1px solid var(--line); background: var(--s1); color: var(--ink);
    font-size: 13px; font-weight: 500; line-height: 1; white-space: nowrap; transition: background .12s, border-color .12s, color .12s;
  }
  .btn:hover { background: var(--s2); border-color: var(--line2); }
  .btn.primary { background: var(--primary); border-color: transparent; color: var(--on-primary); }
  .btn.primary:hover { background: var(--primary-hover); }
  .btn.primary:active { background: var(--primary-press); }
  .btn.ghost { background: transparent; border-color: transparent; color: var(--ink3); }
  .btn.ghost:hover { background: var(--s2); color: var(--ink); }
  .btn.danger { color: var(--danger); }
  .btn.danger:hover { border-color: color-mix(in srgb, var(--danger) 45%, var(--line)); background: color-mix(in srgb, var(--danger) 8%, var(--s1)); }
  .btn.lg { height: 40px; padding: 0 16px; font-size: 14px; }
  .btn.block { width: 100%; }
  .btn:disabled { opacity: .5; cursor: default; }
  .icon-btn {
    display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; padding: 0;
    border-radius: 8px; border: 1px solid transparent; background: transparent; color: var(--ink3); transition: background .12s, color .12s;
  }
  .icon-btn:hover { background: var(--s3); color: var(--ink); }
  .icon-btn.sm { width: 26px; height: 26px; border-radius: 6px; }
  .icon-btn.sm svg.i { width: 14px; height: 14px; }
  .icon-btn.ok { color: var(--success); }
  .input {
    width: 100%; height: 36px; padding: 0 12px; border-radius: 8px; border: 1px solid var(--line);
    background: var(--s1); color: var(--ink); font-size: 14px; outline: none; transition: border-color .12s, box-shadow .12s;
  }
  .input::placeholder, textarea::placeholder { color: var(--ink4); }
  .input:focus { border-color: var(--line3); box-shadow: 0 0 0 2px color-mix(in srgb, var(--primary) 45%, transparent); }
  .input.mono { font-size: 13px; }
  .field-row { display: flex; gap: 8px; }
  .field-row .input { flex: 1; min-width: 0; }
  .label { font-size: 12px; font-weight: 500; color: var(--ink3); margin: 0 0 6px; display: block; }
  .caption { font-size: 12px; color: var(--ink3); line-height: 1.45; }
  .eyebrow { font-size: 12px; font-weight: 500; letter-spacing: .4px; text-transform: uppercase; color: var(--ink3); }
  kbd { font-size: 11px; padding: 1px 5px; border-radius: 4px; border: 1px solid var(--line2); background: var(--s2); color: var(--ink3); }

  /* ---------- Lobby ---------- */
  #lobby { min-height: 100%; display: flex; flex-direction: column; }
  .topbar { height: 56px; display: flex; align-items: center; justify-content: space-between; padding: 0 20px; border-bottom: 1px solid var(--line); }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 14px; letter-spacing: -0.2px; }
  .mark { width: 22px; height: 22px; border-radius: 6px; background: var(--primary); display: grid; place-items: center; color: #fff; }
  .mark svg.i { width: 13px; height: 13px; stroke-width: 2.2; }
  .me-chip { display: inline-flex; align-items: center; gap: 8px; height: 32px; padding: 0 10px 0 4px; border-radius: 9999px;
    border: 1px solid var(--line); background: var(--s1); color: var(--ink2); font-size: 13px; }
  .me-chip:hover { border-color: var(--line2); }
  .lobby-main { flex: 1; width: 100%; max-width: 980px; margin: 0 auto; padding: 72px 24px 48px; display: grid;
    grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr); gap: 56px; align-items: start; }
  .hero h1 { font-size: 44px; line-height: 1.08; letter-spacing: -1.4px; font-weight: 600; margin: 16px 0 16px; }
  .hero p { font-size: 17px; line-height: 1.55; color: var(--ink3); margin: 0 0 32px; max-width: 440px; letter-spacing: -0.1px; }
  .badge { display: inline-flex; align-items: center; gap: 6px; padding: 3px 10px; border-radius: 9999px; background: var(--s2);
    border: 1px solid var(--line); color: var(--ink2); font-size: 12px; }
  .badge svg.i { width: 12px; height: 12px; }
  .features { display: grid; gap: 14px; }
  .feature { display: flex; gap: 12px; align-items: flex-start; }
  .feature .fi { width: 28px; height: 28px; border-radius: 8px; border: 1px solid var(--line); background: var(--s1); display: grid; place-items: center; color: var(--ink2); flex: none; }
  .feature b { display: block; font-weight: 500; font-size: 14px; color: var(--ink); }
  .feature span { font-size: 13px; color: var(--ink3); }
  .panel { background: var(--s1); border: 1px solid var(--line); border-radius: 12px; padding: 24px; box-shadow: inset 0 1px 0 var(--edge); }
  .panel h2 { margin: 0 0 4px; font-size: 18px; font-weight: 600; letter-spacing: -0.3px; }
  .divider { display: flex; align-items: center; gap: 12px; margin: 20px 0; color: var(--ink4); font-size: 12px; }
  .divider::before, .divider::after { content: ""; flex: 1; height: 1px; background: var(--line); }
  .recent { margin-top: 24px; }
  .recent-list { margin-top: 8px; border: 1px solid var(--line); border-radius: 12px; overflow: hidden; }
  .recent-item { display: flex; align-items: center; gap: 10px; padding: 10px 8px 10px 14px; background: var(--s1); border-top: 1px solid var(--line); cursor: pointer; }
  .recent-item:first-child { border-top: 0; }
  .recent-item:hover { background: var(--s2); }
  .recent-item .code { flex: 1; min-width: 0; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .recent-item .when { font-size: 12px; color: var(--ink4); }
  @media (max-width: 820px) {
    .lobby-main { grid-template-columns: 1fr; padding-top: 40px; gap: 32px; }
    .hero h1 { font-size: 34px; letter-spacing: -1px; }
    .hero p { margin-bottom: 24px; }
  }

  /* ---------- Chat layout ---------- */
  #chat { height: 100%; height: 100dvh; display: flex; flex-direction: column; }
  .chat-head { height: 56px; flex: none; display: flex; align-items: center; gap: 8px; padding: 0 12px; border-bottom: 1px solid var(--line); background: var(--canvas); }
  .room-meta { flex: 1; min-width: 0; display: flex; flex-direction: column; justify-content: center; line-height: 1.25; }
  .room-title { display: flex; align-items: center; gap: 6px; font-weight: 600; font-size: 14px; letter-spacing: -0.2px; min-width: 0; }
  .room-title .mono { font-weight: 500; font-size: 13.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .room-title svg.i { width: 13px; height: 13px; color: var(--ink3); }
  .presence { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--ink3); background: none; border: 0; padding: 0; text-align: left; }
  .presence:hover { color: var(--ink2); }
  .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--ink4); flex: none; }
  .dot.on { background: var(--success); }
  .dot.wait { background: #d9a43c; }
  .head-actions { display: flex; align-items: center; gap: 4px; }
  .avatars { display: inline-flex; margin-right: 4px; }
  .avatars .avatar { width: 22px; height: 22px; font-size: 10px; border: 2px solid var(--canvas); margin-left: -6px; }
  .avatars .avatar:first-child { margin-left: 0; }

  .scroller { flex: 1; overflow-y: auto; overscroll-behavior: contain; position: relative; }
  .messages { max-width: 840px; margin: 0 auto; padding: 20px 16px 12px; display: flex; flex-direction: column; }
  .day { align-self: center; margin: 18px 0 10px; font-size: 12px; color: var(--ink3); font-weight: 500; padding: 2px 10px; border-radius: 9999px; border: 1px solid var(--line); background: var(--s1); }
  .event { align-self: center; margin: 8px 0; font-size: 12px; color: var(--ink4); text-align: center; max-width: 90%; }
  .event b { color: var(--ink3); font-weight: 500; }

  .msg { display: flex; gap: 10px; margin-top: 12px; align-items: flex-start; max-width: 100%; }
  .msg.grouped { margin-top: 3px; }
  .msg.mine { flex-direction: row-reverse; }
  .avatar { width: 30px; height: 30px; border-radius: 50%; flex: none; display: grid; place-items: center; font-size: 11.5px; font-weight: 600;
    background: hsl(var(--h, 235) 22% 22%); color: hsl(var(--h, 235) 55% 82%); letter-spacing: 0; user-select: none; }
  [data-theme="light"] .avatar { background: hsl(var(--h, 235) 48% 91%); color: hsl(var(--h, 235) 40% 34%); }
  .avatar-space { width: 30px; flex: none; }
  .msg-body { min-width: 0; max-width: min(640px, 82%); display: flex; flex-direction: column; align-items: flex-start; }
  .msg.mine .msg-body { align-items: flex-end; }
  .msg-head { display: flex; align-items: baseline; gap: 8px; margin: 0 2px 4px; font-size: 12px; }
  .msg-name { font-weight: 600; color: var(--ink); font-size: 13px; letter-spacing: -0.1px; }
  .msg-time { color: var(--ink4); }
  .bubble-row { display: flex; align-items: flex-start; gap: 4px; max-width: 100%; position: relative; }
  .msg.mine .bubble-row { flex-direction: row-reverse; }
  .bubble { min-width: 0; max-width: 100%; padding: 8px 12px; border-radius: 12px; background: var(--s1); border: 1px solid var(--line);
    color: var(--ink); overflow-wrap: anywhere; box-shadow: inset 0 1px 0 var(--edge); }
  .msg.mine .bubble { background: var(--mine); border-color: var(--mine-line); }
  .msg:not(.mine) .bubble { border-top-left-radius: 4px; }
  .msg.mine .bubble { border-top-right-radius: 4px; }
  .msg.grouped:not(.mine) .bubble { border-top-left-radius: 12px; }
  .msg.grouped.mine .bubble { border-top-right-radius: 12px; }
  .msg-text.plain { white-space: pre-wrap; }
  .msg-text.clamped { max-height: 320px; overflow: hidden;
    -webkit-mask-image: linear-gradient(#000 calc(100% - 72px), transparent); mask-image: linear-gradient(#000 calc(100% - 72px), transparent); }
  .read-more { display: block; margin: 6px 0 0; padding: 4px 0; border: 0; background: none; color: var(--primary-hover); font-size: 13px; font-weight: 500; }
  [data-theme="light"] .read-more { color: var(--primary); }
  .read-more:hover { text-decoration: underline; }
  .bubble.image { padding: 4px; line-height: 0; width: fit-content; }
  .bubble.image img { display: block; max-width: 100%; max-height: 420px; height: auto; border-radius: 9px; cursor: zoom-in; background: var(--s3); }
  .msg.flash .bubble { animation: flash 1.4s ease-out; }
  @keyframes flash { from { box-shadow: 0 0 0 3px color-mix(in srgb, var(--primary) 40%, transparent); } }
  /* Sticky: beside long messages the buttons follow whatever part is on screen. */
  .msg-actions { display: flex; flex: none; gap: 2px; padding: 2px; border-radius: 8px; border: 1px solid transparent;
    position: sticky; top: 8px; align-self: flex-start; margin: 3px 0; transition: background .12s, border-color .12s; }
  @media (hover: hover) {
    .msg:hover .msg-actions, .msg:focus-within .msg-actions { border-color: var(--line); background: var(--s2); }
  }

  /* ---------- Selecting messages ---------- */
  .msg-check { display: none; flex: none; width: 20px; height: 20px; padding: 0; place-items: center; position: sticky; top: 10px; margin-top: 9px;
    border-radius: 6px; border: 1.5px solid var(--line3); background: var(--s1); color: transparent; }
  .msg-check svg.i { width: 12px; height: 12px; stroke-width: 3; }
  .msg.mine .msg-check { order: 1; margin-right: auto; }
  .msg.selected .msg-check { background: var(--primary); border-color: var(--primary); color: #fff; }
  .selecting .msg-check { display: grid; }
  .selecting .msg { cursor: pointer; user-select: none; -webkit-user-select: none; }
  .selecting .msg-actions { display: none; }
  .selecting .msg.selected .bubble { border-color: var(--primary); }
  .selecting .composer { display: none; }
  .select-bar { display: none; flex: none; padding: 8px 16px calc(12px + env(safe-area-inset-bottom)); }
  .selecting .select-bar { display: block; }
  .select-inner { max-width: 840px; margin: 0 auto; display: flex; align-items: center; gap: 6px; padding: 8px 8px 8px 14px;
    border: 1px solid var(--line); border-radius: 12px; background: var(--s1); }
  .select-inner #selectCount { flex: 1; min-width: 0; font-weight: 500; }

  /* ---------- Markdown ---------- */
  .md > :first-child { margin-top: 0 !important; }
  .md > :last-child { margin-bottom: 0 !important; }
  .md p { margin: 0 0 8px; }
  .md h1, .md h2, .md h3, .md h4, .md h5, .md h6 { margin: 12px 0 6px; line-height: 1.3; font-weight: 600; letter-spacing: -0.3px; }
  .md h1 { font-size: 19px; } .md h2 { font-size: 17px; } .md h3 { font-size: 15px; } .md h4, .md h5, .md h6 { font-size: 14px; }
  .md ul, .md ol { margin: 4px 0 8px; padding-left: 22px; }
  .md li { margin: 2px 0; }
  .md li > ul, .md li > ol { margin: 2px 0; }
  .md li.task { list-style: none; margin-left: -20px; }
  .md li.task input { margin: 0 6px 0 0; vertical-align: -1px; accent-color: var(--primary); }
  .md li.task > ul, .md li.task > ol { padding-left: 42px; }
  .md blockquote { margin: 6px 0 8px; padding: 2px 0 2px 12px; border-left: 2px solid var(--line3); color: var(--ink2); }
  .md hr { border: 0; border-top: 1px solid var(--line2); margin: 12px 0; }
  .md code { font-size: 12.5px; padding: 1px 5px; border-radius: 4px; background: var(--s3); border: 1px solid var(--line); }
  .msg.mine .md code { background: color-mix(in srgb, var(--canvas) 30%, transparent); }
  .md del { color: var(--ink3); }
  .md .table-wrap { overflow-x: auto; margin: 6px 0 8px; }
  .md table { border-collapse: collapse; font-size: 13px; }
  .md th, .md td { border: 1px solid var(--line2); padding: 4px 10px; text-align: left; }
  .md th { background: var(--s2); font-weight: 600; }
  .codeblock { margin: 6px 0 8px; border: 1px solid var(--line); border-radius: 8px; background: var(--code-bg); overflow: hidden; min-width: min(100%, 320px); }
  .codehead { display: flex; align-items: center; justify-content: space-between; height: 30px; padding: 0 4px 0 12px;
    border-bottom: 1px solid var(--line); font-size: 11.5px; color: var(--ink3); font-family: inherit; }
  .codeblock pre { margin: 0; padding: 10px 12px; overflow-x: auto; font-size: 12.5px; line-height: 1.6; tab-size: 4; }
  .codeblock pre code { padding: 0; border: 0; background: none; font-size: inherit; white-space: pre; }
  .tk-kw { color: var(--tk-kw); } .tk-str { color: var(--tk-str); } .tk-num, .tk-lit { color: var(--tk-num); }
  .tk-com { color: var(--tk-com); font-style: italic; } .tk-fn { color: var(--tk-fn); } .tk-type { color: var(--tk-type); }
  .tk-attr { color: var(--tk-attr); } .tk-tag { color: var(--tk-tag); } .tk-meta, .tk-var { color: var(--tk-meta); }
  .tk-var { color: var(--tk-num); }
  .tk-ins { color: var(--success); } .tk-del { color: var(--danger); }

  /* ---------- Empty state ---------- */
  .empty { margin: auto; padding: 56px 16px; text-align: center; max-width: 420px; }
  .empty .em-icon { width: 44px; height: 44px; border-radius: 12px; margin: 0 auto 16px; display: grid; place-items: center;
    background: var(--s1); border: 1px solid var(--line); color: var(--ink2); }
  .empty h3 { margin: 0 0 6px; font-size: 16px; font-weight: 600; letter-spacing: -0.2px; }
  .empty p { margin: 0 0 18px; color: var(--ink3); font-size: 13px; }

  /* ---------- Prompt card ---------- */
  .prompt { align-self: center; width: min(520px, 100%); margin: 12px 0; padding: 14px 16px; border-radius: 12px;
    background: var(--s1); border: 1px solid var(--line2); box-shadow: inset 0 1px 0 var(--edge); }
  .prompt-top { display: flex; gap: 10px; align-items: flex-start; }
  .prompt-top .avatar { width: 26px; height: 26px; font-size: 10.5px; }
  .prompt b { font-weight: 600; }
  .prompt .caption { margin-top: 2px; }
  .prompt-actions { display: flex; gap: 8px; margin-top: 12px; justify-content: flex-end; flex-wrap: wrap; }

  .del-preview { max-height: 84px; overflow: hidden; padding: 8px 12px; border: 1px solid var(--line); border-radius: 8px; background: var(--s2);
    color: var(--ink2); font-size: 13px; white-space: pre-wrap; overflow-wrap: anywhere; }

  /* ---------- Composer ---------- */
  .composer { flex: none; padding: 8px 16px calc(12px + env(safe-area-inset-bottom)); }
  .composer-inner { max-width: 840px; margin: 0 auto; }
  .composer-box { display: flex; align-items: flex-end; gap: 6px; padding: 6px; border: 1px solid var(--line); border-radius: 12px; background: var(--s1);
    transition: border-color .12s, box-shadow .12s; box-shadow: inset 0 1px 0 var(--edge); }
  .composer-box:focus-within { border-color: var(--line3); box-shadow: 0 0 0 2px color-mix(in srgb, var(--primary) 35%, transparent); }
  .composer textarea { flex: 1; min-width: 0; border: 0; outline: none; resize: none; background: transparent; padding: 6px 4px;
    max-height: 40vh; min-height: 32px; font-size: 14px; line-height: 1.5; }
  .send-btn { width: 32px; height: 32px; border-radius: 8px; border: 0; background: var(--primary); color: #fff; display: grid; place-items: center; flex: none; }
  .send-btn:hover { background: var(--primary-hover); }
  .send-btn:disabled { background: var(--s4); color: var(--ink4); cursor: default; }
  .composer-hint { display: flex; justify-content: space-between; gap: 8px; margin: 6px 4px 0; font-size: 11.5px; color: var(--ink4); }
  .tray { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
  .thumb { position: relative; width: 64px; height: 64px; border-radius: 8px; overflow: hidden; border: 1px solid var(--line); background: var(--s2); }
  .thumb img { width: 100%; height: 100%; object-fit: cover; display: block; }
  .thumb button { position: absolute; top: 3px; right: 3px; width: 20px; height: 20px; border-radius: 50%; border: 0; display: grid; place-items: center;
    background: rgba(0,0,0,.65); color: #fff; padding: 0; }
  .thumb button svg.i { width: 12px; height: 12px; }
  @media (hover: none) { .composer textarea { font-size: 16px; } }

  .jump { position: absolute; left: 50%; transform: translateX(-50%); bottom: 12px; z-index: 2; }
  .jump .btn { border-radius: 9999px; box-shadow: 0 6px 20px rgba(0,0,0,.3); background: var(--s3); }
  .scroll-wrap { position: relative; flex: 1; min-height: 0; display: flex; flex-direction: column; }

  /* ---------- Overlays ---------- */
  .backdrop { position: fixed; inset: 0; background: var(--overlay); z-index: 20; display: flex; align-items: center; justify-content: center; padding: 16px;
    animation: fade .14s ease-out; }
  @keyframes fade { from { opacity: 0; } }
  .modal { width: min(420px, 100%); max-height: calc(100dvh - 32px); overflow: auto; background: var(--s1); border: 1px solid var(--line2);
    border-radius: 12px; box-shadow: 0 24px 60px rgba(0,0,0,.45), inset 0 1px 0 var(--edge); animation: pop .16s ease-out; }
  @keyframes pop { from { transform: translateY(6px) scale(.985); opacity: 0; } }
  .modal-head { display: flex; align-items: center; justify-content: space-between; padding: 16px 16px 0 20px; }
  .modal-head h2 { margin: 0; font-size: 16px; font-weight: 600; letter-spacing: -0.2px; }
  .modal-body { padding: 16px 20px 20px; }
  .qr { width: 196px; height: 196px; margin: 4px auto 18px; padding: 10px; background: #fff; border-radius: 12px; border: 1px solid var(--line); }
  .qr svg { width: 100%; height: 100%; display: block; }
  .stack { display: grid; gap: 14px; }
  .warn-note { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border-radius: 8px; background: var(--s2); border: 1px solid var(--line); }
  .warn-note svg.i { width: 14px; height: 14px; margin-top: 2px; color: var(--ink3); }

  .sheet-backdrop { justify-content: flex-end; align-items: stretch; padding: 0; }
  .sheet { width: min(400px, 100%); height: 100%; overflow-y: auto; background: var(--s1); border-left: 1px solid var(--line2);
    animation: slide .18s ease-out; display: flex; flex-direction: column; }
  @keyframes slide { from { transform: translateX(24px); opacity: 0; } }
  .sheet-head { height: 56px; flex: none; display: flex; align-items: center; justify-content: space-between; padding: 0 12px 0 20px; border-bottom: 1px solid var(--line); }
  .sheet-head h2 { margin: 0; font-size: 15px; font-weight: 600; }
  .section { padding: 18px 20px; border-bottom: 1px solid var(--line); }
  .section:last-child { border-bottom: 0; }
  .section .eyebrow { margin-bottom: 12px; display: block; }
  .setting { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 8px 0; }
  .setting .txt { min-width: 0; }
  .setting .txt b { display: block; font-weight: 500; font-size: 13.5px; }
  .setting .txt span { display: block; font-size: 12px; color: var(--ink3); margin-top: 1px; }
  .setting.col { flex-direction: column; align-items: stretch; gap: 8px; }
  .switch { position: relative; width: 32px; height: 18px; flex: none; }
  .switch input { position: absolute; inset: 0; opacity: 0; margin: 0; cursor: pointer; }
  .switch span { position: absolute; inset: 0; border-radius: 9999px; background: var(--s4); border: 1px solid var(--line2); transition: background .14s; pointer-events: none; }
  .switch span::after { content: ""; position: absolute; top: 2px; left: 2px; width: 12px; height: 12px; border-radius: 50%; background: var(--ink3); transition: transform .14s, background .14s; }
  .switch input:checked + span { background: var(--primary); border-color: transparent; }
  .switch input:checked + span::after { transform: translateX(14px); background: #fff; }
  .switch input:focus-visible + span { outline: 2px solid color-mix(in srgb, var(--primary) 50%, transparent); outline-offset: 2px; }
  .seg { display: flex; padding: 2px; gap: 2px; border-radius: 9999px; background: var(--canvas); border: 1px solid var(--line); }
  .seg button { flex: 1; height: 28px; border: 0; border-radius: 9999px; background: transparent; color: var(--ink3); font-size: 12.5px; font-weight: 500; display: inline-flex; align-items: center; justify-content: center; gap: 6px; }
  .seg button:hover { color: var(--ink); }
  .seg button.on { background: var(--s3); color: var(--ink); box-shadow: inset 0 0 0 1px var(--line2); }
  .seg svg.i { width: 13px; height: 13px; }

  .members { display: grid; gap: 2px; }
  .member { display: flex; align-items: center; gap: 10px; padding: 6px 4px; border-radius: 8px; }
  .member .avatar { width: 28px; height: 28px; font-size: 11px; }
  .member .nm { flex: 1; min-width: 0; font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .member .tag { font-size: 11.5px; color: var(--ink4); }

  #lightbox { position: fixed; inset: 0; z-index: 30; background: rgba(1, 1, 2, .92); display: flex; flex-direction: column; animation: fade .14s; }
  #lightbox .lb-bar { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 12px; color: #d0d6e0; }
  #lightbox .lb-bar .caption { color: #8a8f98; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  #lightbox .lb-bar .icon-btn { color: #d0d6e0; }
  #lightbox .lb-bar .icon-btn:hover { background: #18191a; color: #fff; }
  #lightbox .lb-img { flex: 1; min-height: 0; display: flex; align-items: center; justify-content: center; padding: 0 16px 16px; }
  #lightbox img { max-width: 100%; max-height: 100%; object-fit: contain; border-radius: 6px; }

  #dropzone { position: fixed; inset: 10px; z-index: 25; border: 1.5px dashed var(--primary); border-radius: 16px;
    background: color-mix(in srgb, var(--canvas) 80%, transparent); display: flex; align-items: center; justify-content: center;
    font-size: 15px; font-weight: 500; color: var(--ink); pointer-events: none; gap: 8px; }
  #toast { position: fixed; left: 50%; bottom: 96px; transform: translate(-50%, 8px); z-index: 40; opacity: 0; pointer-events: none;
    background: var(--s3); color: var(--ink); border: 1px solid var(--line2); border-radius: 8px; padding: 8px 14px; font-size: 13px;
    box-shadow: 0 10px 30px rgba(0,0,0,.35); transition: opacity .16s, transform .16s; max-width: calc(100vw - 32px); text-align: center; }
  #toast.show { opacity: 1; transform: translate(-50%, 0); }
  .notice { margin: 12px auto 0; max-width: 808px; width: calc(100% - 32px); padding: 10px 12px; border-radius: 8px; font-size: 13px;
    border: 1px solid color-mix(in srgb, var(--danger) 40%, var(--line)); color: var(--ink2); background: color-mix(in srgb, var(--danger) 7%, var(--s1)); }

  @media (max-width: 560px) {
    .hide-sm { display: none !important; }
    .chat-head { padding: 0 6px; gap: 4px; }
    .messages { padding: 14px 10px 8px; }
    .composer { padding: 6px 8px calc(8px + env(safe-area-inset-bottom)); }
    .msg-body { max-width: 86%; }
    .avatar-space, .msg:not(.mine) > .avatar { width: 26px; height: 26px; }
    .select-bar { padding: 6px 8px calc(8px + env(safe-area-inset-bottom)); }
    .composer-hint .hint-keys { display: none; }
  }
</style>
</head>
<body>

<!-- ============ Lobby ============ -->
<div id="lobby" class="hidden">
  <div class="topbar">
    <div class="brand"><span class="mark" data-icon="clip"></span>P2P Board</div>
    <div style="display:flex;gap:6px;align-items:center">
      <button class="me-chip" id="lobbyMe" type="button" title="Change your name"></button>
      <button class="icon-btn" id="lobbySettings" type="button" aria-label="Settings" title="Settings" data-icon="settings"></button>
    </div>
  </div>
  <div class="lobby-main">
    <div class="hero">
      <span class="badge"><span data-icon="lock"></span>End-to-end encrypted</span>
      <h1>Move text and photos between your devices.</h1>
      <p>Open a room on your phone and your computer. Paste on one, copy on the other. Nothing is readable or stored on the server.</p>
      <div class="features">
        <div class="feature"><span class="fi" data-icon="lock"></span><div><b>Encrypted in your browser</b><span>The room code is the key. It never leaves your device.</span></div></div>
        <div class="feature"><span class="fi" data-icon="zap"></span><div><b>Instant, on any network</b><span>Messages are relayed live to everyone in the room.</span></div></div>
        <div class="feature"><span class="fi" data-icon="code"></span><div><b>Markdown and code</b><span>Formatted text and highlighted code blocks with one-click copy.</span></div></div>
      </div>
    </div>
    <div>
      <div class="panel">
        <h2>Start sharing</h2>
        <div class="caption" style="margin-bottom:16px">Create a room, then scan its QR code on your other device.</div>
        <button class="btn primary lg block" id="createBtn" type="button"><span data-icon="plus"></span>Create a room</button>
        <div class="divider">or join with a code</div>
        <form id="joinForm" class="field-row" autocomplete="off">
          <input class="input mono" id="joinInput" placeholder="quiet-maple-otter-42" aria-label="Room code" spellcheck="false" autocapitalize="off">
          <button class="btn" type="submit">Join</button>
        </form>
      </div>
      <div class="recent hidden" id="recentBox">
        <span class="eyebrow">Recent rooms</span>
        <div class="recent-list" id="recentList"></div>
      </div>
    </div>
  </div>
</div>

<!-- ============ Chat ============ -->
<div id="chat" class="hidden">
  <div class="chat-head">
    <button class="icon-btn" id="backBtn" type="button" aria-label="Leave room" title="Leave room" data-icon="back"></button>
    <div class="room-meta">
      <div class="room-title"><span data-icon="lock"></span><span class="mono" id="roomCode"></span></div>
      <button class="presence" id="presenceBtn" type="button"><span class="dot" id="dot"></span><span id="presenceText">Connecting…</span></button>
    </div>
    <div class="head-actions">
      <button class="btn ghost hide-sm" id="membersBtn" type="button" title="People in this room"><span class="avatars" id="avatarStack"></span><span id="memberCount"></span></button>
      <button class="btn primary" id="inviteBtn" type="button"><span data-icon="userPlus"></span><span class="hide-sm">Invite</span></button>
      <button class="icon-btn" id="selectBtn" type="button" aria-label="Select messages" aria-pressed="false" title="Select messages" data-icon="select"></button>
      <button class="icon-btn" id="settingsBtn" type="button" aria-label="Settings" title="Settings" data-icon="settings"></button>
    </div>
  </div>
  <div id="insecure" class="notice hidden">
    Encryption needs a secure page. Open this site over <b>https://</b> or on <b>localhost</b>. Plain http:// addresses like 192.168.x.x can't use the browser's crypto.
  </div>
  <div class="scroll-wrap">
    <div class="scroller" id="scroller">
      <div class="messages" id="messages"></div>
    </div>
    <div class="jump hidden" id="jump"><button class="btn" type="button"><span data-icon="arrowDown"></span>New messages</button></div>
  </div>
  <div class="composer">
    <div class="composer-inner">
      <div class="tray hidden" id="tray"></div>
      <div class="composer-box">
        <button class="icon-btn" id="attachBtn" type="button" aria-label="Attach photos" title="Attach photos" data-icon="image"></button>
        <input id="fileInput" type="file" accept="image/*" multiple class="hidden">
        <textarea id="input" rows="1" placeholder="Message" aria-label="Message"></textarea>
        <button class="send-btn" id="sendBtn" type="button" aria-label="Send" title="Send" data-icon="send" disabled></button>
      </div>
      <div class="composer-hint"><span id="hintLeft">Markdown supported</span><span class="hint-keys" id="hintKeys"></span></div>
    </div>
  </div>
  <div class="select-bar">
    <div class="select-inner">
      <span id="selectCount" aria-live="polite"></span>
      <button class="btn ghost" id="selectAll" type="button"></button>
      <button class="btn" id="selectCancel" type="button">Cancel</button>
      <button class="btn danger" id="selectDelete" type="button"><span data-icon="trash"></span>Delete</button>
    </div>
  </div>
</div>

<div id="lightbox" class="hidden">
  <div class="lb-bar">
    <span class="caption" id="lbCaption"></span>
    <div style="display:flex;gap:4px">
      <button class="icon-btn" id="lbCopy" type="button" aria-label="Copy image" title="Copy image" data-icon="copy"></button>
      <button class="icon-btn" id="lbSave" type="button" aria-label="Save image" title="Save image" data-icon="download"></button>
      <button class="icon-btn" id="lbClose" type="button" aria-label="Close" title="Close" data-icon="x"></button>
    </div>
  </div>
  <div class="lb-img"><img id="lbImg" alt=""></div>
</div>
<div id="dropzone" class="hidden"><span data-icon="image"></span>Drop photos to attach</div>
<div id="toast" role="status" aria-live="polite"></div>
<div id="layer"></div>

<script>
(function () {
  "use strict";

  // =====================================================================
  // Constants
  // =====================================================================
  var MAX_MESSAGES = 300, HISTORY_LIMIT = 100, MAX_TEXT = 200000, CHUNK = 60000, MAX_WS_BUFFER = 2 * 1024 * 1024;
  var MAX_IMAGE_BYTES = 8 * 1024 * 1024, MAX_IMAGE_B64 = Math.ceil(MAX_IMAGE_BYTES / 3) * 4 + 8, MAX_DIM = 2560, JPEG_QUALITY = 0.85;
  var IMAGE_TYPES = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif" };
  var KDF_ITERATIONS = 250000, LEGACY_RE = /^[a-z0-9-]{1,40}$/, GROUP_MS = 5 * 60 * 1000;
  var enc = new TextEncoder(), dec = new TextDecoder();
  var isTouch = matchMedia("(hover: none)").matches;

  var ADJ = ("amber ancient autumn azure bold brave breezy bright brisk calm candid cheerful clever cobalt coral cosmic cozy crimson crisp " +
    "curious dapper daring dawn deep dreamy dusty eager early electric emerald fancy fearless fizzy fluffy frosty fuzzy gentle giant " +
    "gilded glad glossy golden grand happy hazy hidden hollow humble icy ivory jade jolly keen kind lively lucky lunar magic mellow merry " +
    "mighty misty modern mossy neat nifty nimble noble olive opal orange pastel patient peaceful plucky plush polar proud quick quiet rapid " +
    "rare rosy royal rugged rustic sandy scarlet secret shiny shy silent silver simple sleepy smooth snowy snug solar sonic sparkly spicy " +
    "spry steady stormy sturdy sunny super sweet swift tidy tiny topaz tranquil tropical velvet vivid warm wild windy wise witty young zen zesty").split(" ");
  var NOUN = ("acorn anchor apple arrow aspen aurora badger bamboo banjo beacon beaver berry birch bison biscuit blossom boulder breeze brook " +
    "bubble button cactus camel candle canyon cedar cherry cliff cloud clover comet compass cookie cosmos cotton coyote crane crayon creek " +
    "cricket crystal cypress daisy delta desert dolphin dove dragon dune eagle ember falcon fern fig finch fjord flame forest fox galaxy " +
    "garden gecko geyser glacier granite grove harbor hawk hazel heron hill honey horizon island ivy jaguar jasmine jungle kayak kettle kite " +
    "koala lagoon lake lantern lark lemon leopard lily lion llama lotus lynx maple marble meadow meteor mint moon moose moss mountain nebula " +
    "nectar oak oasis ocean orbit orchid otter owl panda panther parrot pebble pelican penguin pepper pine planet plum pond poppy prairie " +
    "puffin quartz rabbit raccoon rain raven reef river robin rocket rose sage salmon sapphire savanna seal shadow shell sierra sky sparrow " +
    "spruce squirrel star stone storm summit sun swan tiger timber tulip tundra turtle valley violet volcano walnut walrus wave willow wind " +
    "wolf wren yak zebra zephyr").split(" ");

  // =====================================================================
  // Small helpers
  // =====================================================================
  var $ = function (id) { return document.getElementById(id); };

  function rand(n, chars) {
    chars = chars || "abcdefghijklmnopqrstuvwxyz0123456789";
    var a = new Uint32Array(n), s = "";
    crypto.getRandomValues(a);
    for (var i = 0; i < n; i++) s += chars[a[i] % chars.length];
    return s;
  }
  function randInt(n) { var a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] % n; }
  function pick(list) { return list[randInt(list.length)]; }
  function cap(w) { return w.charAt(0).toUpperCase() + w.slice(1); }
  function twoDigits() { return String(10 + randInt(90)); }
  function randomRoomCode() { return pick(ADJ) + "-" + pick(NOUN) + "-" + pick(NOUN) + "-" + twoDigits(); }
  function randomUserName() { return cap(pick(ADJ)) + cap(pick(NOUN)) + twoDigits(); }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return c === "&" ? "&amp;" : c === "<" ? "&lt;" : c === ">" ? "&gt;" : c === '"' ? "&quot;" : "&#39;";
    });
  }

  function fmtSize(n) {
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return Math.round(n / 1024) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
  }
  function fmtTime(ts) { return new Date(ts).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }); }
  function fmtFull(ts) { return new Date(ts).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }); }
  function dayKey(ts) { var d = new Date(ts); return d.getFullYear() + "-" + d.getMonth() + "-" + d.getDate(); }
  function dayLabel(ts) {
    var d = new Date(ts), now = new Date(), y = new Date(); y.setDate(now.getDate() - 1);
    if (dayKey(ts) === dayKey(now.getTime())) return "Today";
    if (dayKey(ts) === dayKey(y.getTime())) return "Yesterday";
    return d.toLocaleDateString([], { weekday: "short", month: "short", day: "numeric", year: d.getFullYear() === now.getFullYear() ? undefined : "numeric" });
  }
  function timeAgo(ts) {
    var s = Math.floor((Date.now() - ts) / 1000);
    if (s < 60) return "just now";
    var m = Math.floor(s / 60); if (m < 60) return m + "m ago";
    var h = Math.floor(m / 60); if (h < 24) return h + "h ago";
    var d = Math.floor(h / 24); if (d < 7) return d + "d ago";
    return new Date(ts).toLocaleDateString();
  }

  var ICONS = {
    clip: '<rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>',
    copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    select: '<path d="M21 11v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/><path d="m8 11 4 4L22 5"/>',
    trash: '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="m19 6-1 14H6L5 6"/>',
    download: '<path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/>',
    image: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-5-5L5 21"/>',
    send: '<path d="M12 19V5"/><path d="m5 12 7-7 7 7"/>',
    settings: '<path d="M4 6h9"/><path d="M19 6h1"/><circle cx="16" cy="6" r="2.5"/><path d="M4 12h2"/><path d="M12 12h8"/><circle cx="9" cy="12" r="2.5"/><path d="M4 18h11"/><circle cx="18" cy="18" r="2.5"/>',
    userPlus: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M19 8v6"/><path d="M22 11h-6"/>',
    x: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
    back: '<path d="m15 18-6-6 6-6"/>',
    lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
    arrowDown: '<path d="M12 5v14"/><path d="m19 12-7 7-7-7"/>',
    dice: '<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
    plus: '<path d="M12 5v14"/><path d="M5 12h14"/>',
    share: '<path d="M4 12v7a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-7"/><path d="m16 6-4-4-4 4"/><path d="M12 2v13"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.9 4.9 1.4 1.4"/><path d="m17.7 17.7 1.4 1.4"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m4.9 19.1 1.4-1.4"/><path d="m17.7 6.3 1.4-1.4"/>',
    moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
    monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>',
    zap: '<path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/>',
    code: '<path d="m16 18 6-6-6-6"/><path d="m8 6-6 6 6 6"/>',
    info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>'
  };
  function icon(name) { return '<svg class="i" viewBox="0 0 24 24" aria-hidden="true">' + (ICONS[name] || "") + "</svg>"; }
  function hydrateIcons(root) {
    (root || document).querySelectorAll("[data-icon]").forEach(function (e) {
      e.insertAdjacentHTML("afterbegin", icon(e.getAttribute("data-icon")));
      e.removeAttribute("data-icon");
    });
  }

  function h(tag, attrs, kids) {
    var e = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k === "html") e.innerHTML = v;
      else if (k === "style") e.style.cssText = v;
      else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? "" : v);
    });
    (kids || []).forEach(function (c) { if (c !== null && c !== undefined && c !== false) e.append(c); });
    return e;
  }

  function toast(msg) {
    var t = $("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.classList.remove("show"); }, 2400);
  }

  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return true; }
    catch (e) {
      var ta = h("textarea", { style: "position:fixed;opacity:0;top:0" });
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e2) {}
      ta.remove();
      return ok;
    }
  }

  function flashIcon(btn) {
    btn.innerHTML = icon("check");
    btn.classList.add("ok");
    clearTimeout(btn._t);
    btn._t = setTimeout(function () { btn.innerHTML = icon(btn.getAttribute("data-i") || "copy"); btn.classList.remove("ok"); }, 1300);
  }

  function hue(str) { var x = 0; for (var i = 0; i < str.length; i++) x = (x * 31 + str.charCodeAt(i)) >>> 0; return x % 360; }
  function initials(name) {
    var parts = String(name).replace(/([a-z])([A-Z])/g, "$1 $2").split(/[\s_.-]+/).filter(Boolean);
    var s = parts.length > 1 ? parts[0][0] + parts[1][0] : String(name).slice(0, 2);
    return s.toUpperCase();
  }
  function avatar(name) { return h("div", { class: "avatar", style: "--h:" + hue(name), text: initials(name || "?"), "aria-hidden": "true" }); }

  // =====================================================================
  // Settings & identity
  // =====================================================================
  var DEFAULTS = { theme: "system", markdown: true, enterSends: !isTouch, photos: true, history: "ask", historyPhotos: true, notify: false };
  var settings = (function () {
    try { return Object.assign({}, DEFAULTS, JSON.parse(localStorage.getItem("clip-settings") || "{}")); }
    catch (e) { return Object.assign({}, DEFAULTS); }
  })();
  function saveSettings() { localStorage.setItem("clip-settings", JSON.stringify(settings)); }

  function getName() {
    var n = localStorage.getItem("clip-name");
    if (!n) { n = randomUserName(); localStorage.setItem("clip-name", n); }
    return n;
  }
  function nameConfirmed() { return localStorage.getItem("clip-name-ok") === "1"; }
  function setName(n) {
    n = String(n || "").trim().slice(0, 30) || randomUserName();
    localStorage.setItem("clip-name", n);
    localStorage.setItem("clip-name-ok", "1");
    return n;
  }
  var deviceId = localStorage.getItem("clip-device") || (function () { var d = rand(12); localStorage.setItem("clip-device", d); return d; })();
  function getPeerId() {
    var id = sessionStorage.getItem("clip-peer");
    if (!id) { id = rand(16); sessionStorage.setItem("clip-peer", id); }
    return id;
  }
  var myId = getPeerId();

  // ---------- Theme ----------
  var darkMq = matchMedia("(prefers-color-scheme: dark)");
  function applyTheme() {
    var t = settings.theme === "system" ? (darkMq.matches ? "dark" : "light") : settings.theme;
    document.documentElement.setAttribute("data-theme", t);
    document.querySelector('meta[name="theme-color"]').setAttribute("content", t === "dark" ? "#010102" : "#fbfbfc");
  }
  darkMq.addEventListener("change", applyTheme);
  applyTheme();

  // ---------- Recent rooms ----------
  function recentRooms() { try { return JSON.parse(localStorage.getItem("clip-recent") || "[]"); } catch (e) { return []; } }
  function touchRecent(code) {
    var list = recentRooms().filter(function (r) { return r.code !== code; });
    list.unshift({ code: code, ts: Date.now() });
    localStorage.setItem("clip-recent", JSON.stringify(list.slice(0, 8)));
  }
  function forgetRecent(code) {
    localStorage.setItem("clip-recent", JSON.stringify(recentRooms().filter(function (r) { return r.code !== code; })));
  }

  // =====================================================================
  // Crypto
  // =====================================================================
  function toB64(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function fromB64(str) {
    var s = atob(str), a = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
    return a;
  }
  // Slow key derivation, so a room code can't be brute-forced cheaply from its id.
  async function deriveRoom(secret) {
    var base = await crypto.subtle.importKey("raw", enc.encode(secret), "PBKDF2", false, ["deriveBits"]);
    var bits = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: enc.encode("clipboard-room-v3"), iterations: KDF_ITERATIONS, hash: "SHA-256" }, base, 384));
    var key = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
    var id = Array.from(bits.slice(32, 48), function (b) { return b.toString(16).padStart(2, "0"); }).join("");
    return { secret: secret, id: id, key: key };
  }
  async function encrypt(key, text) {
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, enc.encode(text)));
    var out = new Uint8Array(12 + ct.length);
    out.set(iv); out.set(ct, 12);
    return toB64(out);
  }
  async function decrypt(key, b64) {
    try {
      var data = fromB64(b64);
      return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.subarray(0, 12) }, key, data.subarray(12)));
    } catch (e) { return null; }
  }

  // =====================================================================
  // QR code (byte mode, error correction level M)
  // =====================================================================
  var QR = (function () {
    var ECC = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28];
    var BLOCKS = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49];
    function rawModules(v) {
      var r = (16 * v + 128) * v + 64;
      if (v >= 2) { var na = Math.floor(v / 7) + 2; r -= (25 * na - 10) * na - 55; if (v >= 7) r -= 36; }
      return r;
    }
    function dataCodewords(v) { return Math.floor(rawModules(v) / 8) - ECC[v] * BLOCKS[v]; }
    function mul(x, y) { var z = 0; for (var i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11D); z ^= ((y >>> i) & 1) * x; } return z; }
    function divisor(deg) {
      var r = []; for (var i = 0; i < deg - 1; i++) r.push(0); r.push(1);
      var root = 1;
      for (i = 0; i < deg; i++) {
        for (var j = 0; j < r.length; j++) { r[j] = mul(r[j], root); if (j + 1 < r.length) r[j] ^= r[j + 1]; }
        root = mul(root, 2);
      }
      return r;
    }
    function remainder(data, div) {
      var r = div.map(function () { return 0; });
      data.forEach(function (b) {
        var f = b ^ r.shift(); r.push(0);
        div.forEach(function (c, i) { r[i] ^= mul(c, f); });
      });
      return r;
    }
    function encode(text) {
      var bytes = Array.from(enc.encode(text)), v, capBits;
      for (v = 1; v <= 40; v++) { capBits = dataCodewords(v) * 8; if (4 + (v < 10 ? 8 : 16) + bytes.length * 8 <= capBits) break; }
      if (v > 40) throw new Error("Text too long for a QR code");
      var bits = [];
      function put(val, len) { for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); }
      put(4, 4); put(bytes.length, v < 10 ? 8 : 16);
      bytes.forEach(function (b) { put(b, 8); });
      put(0, Math.min(4, capBits - bits.length));
      put(0, (8 - bits.length % 8) % 8);
      for (var pad = 0xEC; bits.length < capBits; pad ^= 0xEC ^ 0x11) put(pad, 8);
      var data = [];
      for (var i = 0; i < bits.length; i += 8) { var b = 0; for (var k = 0; k < 8; k++) b = (b << 1) | bits[i + k]; data.push(b); }

      var nb = BLOCKS[v], el = ECC[v], raw = Math.floor(rawModules(v) / 8), nShort = nb - raw % nb, shortLen = Math.floor(raw / nb);
      var blocks = [], div = divisor(el), off = 0;
      for (i = 0; i < nb; i++) {
        var len = shortLen - el + (i < nShort ? 0 : 1), dat = data.slice(off, off + len);
        off += len;
        var ecc = remainder(dat, div);
        if (i < nShort) dat.push(0);
        blocks.push(dat.concat(ecc));
      }
      var cw = [];
      for (i = 0; i < blocks[0].length; i++) for (var j = 0; j < nb; j++) if (i !== shortLen - el || j >= nShort) cw.push(blocks[j][i]);

      var size = v * 4 + 17, mod = [], fn = [];
      for (i = 0; i < size; i++) { mod.push(new Array(size).fill(false)); fn.push(new Array(size).fill(false)); }
      function setF(x, y, d) { mod[y][x] = d; fn[y][x] = true; }
      for (i = 0; i < size; i++) { setF(6, i, i % 2 === 0); setF(i, 6, i % 2 === 0); }
      function finder(x, y) {
        for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
          var d = Math.max(Math.abs(dx), Math.abs(dy)), xx = x + dx, yy = y + dy;
          if (xx >= 0 && xx < size && yy >= 0 && yy < size) setF(xx, yy, d !== 2 && d !== 4);
        }
      }
      finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
      var al = [];
      if (v > 1) {
        var na = Math.floor(v / 7) + 2, step = v === 32 ? 26 : Math.ceil((v * 4 + 4) / (na * 2 - 2)) * 2;
        al = [6];
        for (var pos = size - 7; al.length < na; pos -= step) al.splice(1, 0, pos);
      }
      for (i = 0; i < al.length; i++) for (j = 0; j < al.length; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === al.length - 1) || (i === al.length - 1 && j === 0)) continue;
        for (var ay = -2; ay <= 2; ay++) for (var ax = -2; ax <= 2; ax++) setF(al[i] + ax, al[j] + ay, Math.max(Math.abs(ax), Math.abs(ay)) !== 1);
      }
      function formatBits(mask) {
        var d = mask, r = d; // ECC level M = 0b00
        for (var i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
        var b = ((d << 10) | r) ^ 0x5412;
        function bit(i) { return ((b >>> i) & 1) !== 0; }
        for (i = 0; i <= 5; i++) setF(8, i, bit(i));
        setF(8, 7, bit(6)); setF(8, 8, bit(7)); setF(7, 8, bit(8));
        for (i = 9; i < 15; i++) setF(14 - i, 8, bit(i));
        for (i = 0; i < 8; i++) setF(size - 1 - i, 8, bit(i));
        for (i = 8; i < 15; i++) setF(8, size - 15 + i, bit(i));
        setF(8, size - 8, true);
      }
      formatBits(0);
      if (v >= 7) {
        var rr = v;
        for (i = 0; i < 12; i++) rr = (rr << 1) ^ ((rr >>> 11) * 0x1F25);
        var vb = (v << 12) | rr;
        for (i = 0; i < 18; i++) {
          var bt = ((vb >>> i) & 1) !== 0, a = size - 11 + i % 3, c = Math.floor(i / 3);
          setF(a, c, bt); setF(c, a, bt);
        }
      }
      var bi = 0;
      for (var right = size - 1; right >= 1; right -= 2) {
        if (right === 6) right = 5;
        for (var vert = 0; vert < size; vert++) for (j = 0; j < 2; j++) {
          var x = right - j, up = ((right + 1) & 2) === 0, y = up ? size - 1 - vert : vert;
          if (!fn[y][x] && bi < cw.length * 8) { mod[y][x] = ((cw[bi >>> 3] >>> (7 - (bi & 7))) & 1) !== 0; bi++; }
        }
      }
      function applyMask(m) {
        for (var y = 0; y < size; y++) for (var x = 0; x < size; x++) {
          if (fn[y][x]) continue;
          var inv;
          switch (m) {
            case 0: inv = (x + y) % 2 === 0; break;
            case 1: inv = y % 2 === 0; break;
            case 2: inv = x % 3 === 0; break;
            case 3: inv = (x + y) % 3 === 0; break;
            case 4: inv = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
            case 5: inv = x * y % 2 + x * y % 3 === 0; break;
            case 6: inv = (x * y % 2 + x * y % 3) % 2 === 0; break;
            default: inv = ((x + y) % 2 + x * y % 3) % 2 === 0;
          }
          if (inv) mod[y][x] = !mod[y][x];
        }
      }
      function penalty() {
        var p = 0, dark = 0, x, y;
        for (y = 0; y < size; y++) for (x = 0; x < size; x++) {
          if (mod[y][x]) dark++;
          if (x < size - 1 && y < size - 1) { var c = mod[y][x]; if (c === mod[y][x + 1] && c === mod[y + 1][x] && c === mod[y + 1][x + 1]) p += 3; }
        }
        for (y = 0; y < size; y++) {
          var run = 1, runC = 1;
          for (x = 1; x < size; x++) {
            if (mod[y][x] === mod[y][x - 1]) { run++; if (run === 5) p += 3; else if (run > 5) p++; } else run = 1;
            if (mod[x][y] === mod[x - 1][y]) { runC++; if (runC === 5) p += 3; else if (runC > 5) p++; } else runC = 1;
          }
        }
        return p + Math.max(0, Math.ceil(Math.abs(dark * 20 - size * size * 10) / (size * size)) - 1) * 10;
      }
      var best = 0, bestP = Infinity;
      for (var m = 0; m < 8; m++) {
        applyMask(m); formatBits(m);
        var pp = penalty();
        if (pp < bestP) { bestP = pp; best = m; }
        applyMask(m);
      }
      applyMask(best); formatBits(best);
      return { size: size, mod: mod };
    }
    function svg(text) {
      var q = encode(text), n = q.size + 8, d = "";
      for (var y = 0; y < q.size; y++) for (var x = 0; x < q.size; x++) if (q.mod[y][x]) d += "M" + (x + 4) + " " + (y + 4) + "h1v1h-1z";
      return '<svg viewBox="0 0 ' + n + " " + n + '" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="' + n + '" height="' + n + '" fill="#fff"/><path d="' + d + '" fill="#000"/></svg>';
    }
    return { svg: svg, encode: encode };
  })();

  // =====================================================================
  // Syntax highlighting
  // =====================================================================
  var HL = (function () {
    function set(s) { var o = Object.create(null); s.split(" ").forEach(function (w) { if (w) o[w] = 1; }); return o; }
    var C_LIT = set("true false null NULL nullptr nil None True False undefined NaN Infinity this self super");
    var L = {};
    L.js = { line: ["//"], block: ["/*", "*/"], str: "\"'\u0060", kw: set("as async await break case catch class const continue debugger default delete do else enum export extends finally for from function get if implements import in instanceof interface let new of package private protected public readonly return set static switch throw try type typeof var void while with yield declare namespace abstract keyof satisfies"), lit: C_LIT, types: set("string number boolean any unknown never object symbol bigint Array Promise Map Set Record Partial Date Error JSON Math Object String Number Boolean RegExp console window document") };
    L.py = { line: ["#"], str: "\"'", triple: true, kw: set("and as assert async await break class continue def del elif else except finally for from global if import in is lambda match case nonlocal not or pass raise return try while with yield print"), lit: C_LIT, types: set("int float str bool list dict set tuple bytes object type range len open Exception"), deco: true };
    L.sh = { line: ["#"], str: "\"'", vars: true, kw: set("if then else elif fi for while until do done case esac function in select return exit export local readonly declare source alias unset set shift trap sudo cd echo printf read test"), lit: set("true false"), types: set("ls cat grep sed awk curl wget git npm npx node python pip docker kubectl make chmod chown mkdir rm cp mv tar ssh scp brew apt yarn pnpm wrangler") };
    L.go = { line: ["//"], block: ["/*", "*/"], str: "\"'\u0060", kw: set("break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var"), lit: C_LIT, types: set("int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 float32 float64 string bool byte rune error any make len cap append new panic") };
    L.rust = { line: ["//"], block: ["/*", "*/"], str: "\"", kw: set("as async await break const continue crate dyn else enum extern fn for if impl in let loop match mod move mut pub ref return static struct trait type unsafe use where while"), lit: set("true false self Self None Some Ok Err"), types: set("i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize f32 f64 bool char str String Vec Option Result Box Rc Arc HashMap"), macro: true };
    L.c = { line: ["//"], block: ["/*", "*/"], str: "\"'", pre: true, kw: set("abstract auto break case catch class const constexpr continue default delete do else enum explicit extern final for friend goto if import inline interface namespace new operator override package private protected public register return sealed sizeof static struct switch template throw throws try typedef typename union using virtual void volatile while extends implements instanceof var val fun object when is in out let func guard defer"), lit: C_LIT, types: set("int long short char float double bool boolean byte string String Integer Long Object List Map vector std size_t uint8_t uint32_t int32_t int64_t Int Double Float Bool Any Unit") };
    L.php = { line: ["//", "#"], block: ["/*", "*/"], str: "\"'", vars: true, kw: set("abstract and array as break case catch class clone const continue declare default do echo else elseif empty enddeclare endfor endforeach endif endswitch endwhile extends final finally fn for foreach function global goto if implements include include_once instanceof insteadof interface isset list match namespace new or print private protected public readonly require require_once return static switch throw trait try unset use var while yield"), lit: C_LIT, types: set("") };
    L.rb = { line: ["#"], str: "\"'", kw: set("alias and begin break case class def defined do else elsif end ensure for if in module next not or redo rescue retry return self super then undef unless until when while yield require puts attr_accessor"), lit: set("true false nil"), types: set("") };
    L.sql = { line: ["--"], block: ["/*", "*/"], str: "'\"", ci: true, kw: set("select from where and or not insert into values update set delete create table drop alter add column primary key foreign references index on join left right inner outer full cross group by order having limit offset as distinct union all exists in is like between case when then else end with returning default unique check view trigger begin commit rollback transaction if replace asc desc"), lit: set("null true false"), types: set("int integer bigint smallint text varchar char boolean bool date timestamp timestamptz json jsonb uuid serial real float double numeric decimal blob count sum avg min max coalesce now") };
    L.css = { block: ["/*", "*/"], str: "\"'", css: true, kw: set("important"), lit: set(""), types: set("") };
    L.json = { str: "\"", json: true, kw: set(""), lit: set("true false null"), types: set("") };
    var ALIAS = { javascript: "js", jsx: "js", ts: "js", typescript: "js", tsx: "js", mjs: "js", cjs: "js", node: "js",
      python: "py", py3: "py", bash: "sh", shell: "sh", zsh: "sh", console: "sh", shellscript: "sh", sh: "sh", fish: "sh", powershell: "sh", ps1: "sh",
      golang: "go", rs: "rust", java: "c", kotlin: "c", kt: "c", cpp: "c", "c++": "c", cc: "c", h: "c", hpp: "c", cs: "c", csharp: "c", swift: "c",
      scala: "c", dart: "c", objc: "c", ruby: "rb", scss: "css", less: "css", sass: "css", jsonc: "json", json5: "json", mysql: "sql", postgres: "sql",
      postgresql: "sql", sqlite: "sql", html: "html", xml: "html", svg: "html", vue: "html", svelte: "html", yml: "yaml", toml: "yaml", ini: "yaml", env: "yaml", patch: "diff" };

    function span(cls, text) { return cls ? '<span class="tk-' + cls + '">' + escapeHtml(text) + "</span>" : escapeHtml(text); }
    var ID = /[A-Za-z_$][\w$]*/y, NUM = /(?:0[xX][\da-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|(?:\d[\d_]*(?:\.\d[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d+)?)[a-zA-Z%]*/y;
    var CSSID = /-?[A-Za-z_][\w-]*/y, HEX = /#[\da-fA-F]{3,8}\b/y, AT = /@[\w-]+/y, VAR = /\$(?:\{[^}\n]*\}|[\w@#?*!$-])/y, PHPVAR = /\$[A-Za-z_]\w*/y;

    function generic(code, g) {
      var out = "", i = 0, n = code.length, braces = 0, m;
      while (i < n) {
        var ch = code[i], prev = i ? code[i - 1] : "\n";
        var lc = g.line && g.line.find(function (t) { return code.startsWith(t, i); });
        if (lc && !(g === L.sh && lc === "#" && !/\s/.test(prev)) && !(g.css)) {
          var e = code.indexOf("\n", i); if (e < 0) e = n;
          out += span("com", code.slice(i, e)); i = e; continue;
        }
        if (g.block && code.startsWith(g.block[0], i)) {
          var be = code.indexOf(g.block[1], i + g.block[0].length);
          be = be < 0 ? n : be + g.block[1].length;
          out += span("com", code.slice(i, be)); i = be; continue;
        }
        if (g.pre && ch === "#" && /\n\s*$/.test(code.slice(Math.max(0, i - 40), i) || "\n") ) {
          var pe = code.indexOf("\n", i); if (pe < 0) pe = n;
          out += span("meta", code.slice(i, pe)); i = pe; continue;
        }
        if (g.str.indexOf(ch) >= 0) {
          var j;
          if (g.triple && code.startsWith(ch + ch + ch, i)) {
            j = code.indexOf(ch + ch + ch, i + 3); j = j < 0 ? n : j + 3;
          } else {
            j = i + 1;
            while (j < n && code[j] !== ch) {
              if (code[j] === "\\") j++;
              else if (code[j] === "\n" && ch !== "\u0060") break;
              j++;
            }
            j = Math.min(n, j + 1);
          }
          var s = code.slice(i, j), cls = "str";
          if (g.json && /^\s*:/.test(code.slice(j, j + 20))) cls = "attr";
          out += span(cls, s); i = j; continue;
        }
        if (g.css) {
          if (ch === "{") braces++;
          if (ch === "}") braces = Math.max(0, braces - 1);
          AT.lastIndex = i; if (ch === "@" && (m = AT.exec(code))) { out += span("kw", m[0]); i += m[0].length; continue; }
          HEX.lastIndex = i; if (ch === "#" && braces > 0 && (m = HEX.exec(code))) { out += span("num", m[0]); i += m[0].length; continue; }
          if (/[\d.]/.test(ch) && !/[\w-]/.test(prev)) { NUM.lastIndex = i; if ((m = NUM.exec(code)) && m[0]) { out += span("num", m[0]); i += m[0].length; continue; } }
          CSSID.lastIndex = i;
          if (/[A-Za-z_-]/.test(ch) && !/[\w-]/.test(prev) && (m = CSSID.exec(code))) {
            var w = m[0], after = code.slice(i + w.length).match(/^\s*(.)/);
            var c2 = braces > 0 && after && after[1] === ":" ? "attr" : braces === 0 ? "tag" : "";
            out += span(c2, w); i += w.length; continue;
          }
          out += escapeHtml(ch); i++; continue;
        }
        if (g.vars) {
          var vr = g === L.php ? PHPVAR : VAR;
          vr.lastIndex = i; if (ch === "$" && (m = vr.exec(code))) { out += span("var", m[0]); i += m[0].length; continue; }
        }
        if (g.deco && ch === "@" && /\s/.test(prev)) { var dm = code.slice(i).match(/^@[\w.]+/); if (dm) { out += span("meta", dm[0]); i += dm[0].length; continue; } }
        if (/\d/.test(ch) || (ch === "." && /\d/.test(code[i + 1] || ""))) {
          if (!/[\w$]/.test(prev)) { NUM.lastIndex = i; m = NUM.exec(code); if (m && m[0]) { out += span("num", m[0]); i += m[0].length; continue; } }
        }
        ID.lastIndex = i;
        if (/[A-Za-z_$]/.test(ch) && (m = ID.exec(code))) {
          var word = m[0], key = g.ci ? word.toLowerCase() : word, nextCh = (code.slice(i + word.length).match(/^\s*(\S)/) || [])[1];
          var k = g.kw[key] ? "kw" : g.lit[key] ? "lit" : g.types[key] ? "type"
            : (g.macro && code[i + word.length] === "!") ? "fn"
            : nextCh === "(" ? "fn"
            : (/^[A-Z][a-z]/.test(word) && !g.ci && g !== L.sh) ? "type" : "";
          if (g.json) k = g.lit[key] ? "lit" : "";
          out += span(k, word); i += word.length; continue;
        }
        out += escapeHtml(ch); i++;
      }
      return out;
    }

    function markup(code) {
      var out = "", i = 0, n = code.length, m;
      while (i < n) {
        if (code.startsWith("<!--", i)) { var e = code.indexOf("-->", i); e = e < 0 ? n : e + 3; out += span("com", code.slice(i, e)); i = e; continue; }
        if (code[i] === "<" && (m = code.slice(i).match(/^<\/?[A-Za-z][\w:.-]*|^<[!?][\w-]*/))) {
          out += span("tag", m[0]); i += m[0].length;
          while (i < n && code[i] !== ">") {
            var a = code.slice(i).match(/^\s+|^[^\s=>"'\/]+|^=|^"[^"]*"?|^'[^']*'?|^\/|^./);
            var t = a[0];
            out += /^["']/.test(t) ? span("str", t) : /^[^\s=\/]/.test(t) ? span("attr", t) : escapeHtml(t);
            i += t.length;
          }
          if (i < n) { out += span("tag", ">"); i++; }
          continue;
        }
        if (code[i] === "&" && (m = code.slice(i).match(/^&[#\w]+;/))) { out += span("lit", m[0]); i += m[0].length; continue; }
        out += escapeHtml(code[i]); i++;
      }
      return out;
    }

    function yaml(code) {
      return code.split("\n").map(function (line) {
        if (/^\s*#/.test(line)) return span("com", line);
        if (/^\s*\[.*\]\s*$/.test(line)) return span("tag", line);
        var m = line.match(/^(\s*-?\s*)([^:#\s][^:#]*?)(\s*[:=])(.*)$/);
        if (!m) return escapeHtml(line);
        var val = m[4], cm = val.match(/\s+#.*$/), comment = cm ? cm[0] : "";
        if (cm) val = val.slice(0, cm.index);
        var vs = /^\s*(true|false|null|yes|no|on|off|~)\s*$/i.test(val) ? span("lit", val)
          : /^\s*-?\d[\d_.eE+-]*\s*$/.test(val) ? span("num", val)
          : /^\s*["'].*["']\s*$/.test(val) ? span("str", val) : escapeHtml(val);
        return escapeHtml(m[1]) + span("attr", m[2]) + escapeHtml(m[3]) + vs + (comment ? span("com", comment) : "");
      }).join("\n");
    }

    function diff(code) {
      return code.split("\n").map(function (line) {
        var c = /^(\+\+\+|---)/.test(line) ? "meta" : line[0] === "+" ? "ins" : line[0] === "-" ? "del" : /^@@/.test(line) ? "kw" : /^(diff|index) /.test(line) ? "meta" : "";
        return span(c, line);
      }).join("\n");
    }

    function guess(code) {
      if (/^\s*[{\[][\s\S]*[}\]]\s*$/.test(code) && /"\s*:/.test(code)) return "json";
      if (/^\s*</.test(code) && />\s*$/.test(code)) return "html";
      if (/^(diff --git|@@ |--- |\+\+\+ )/m.test(code) && /^[+-]/m.test(code)) return "diff";
      if (/^\s*(def |class |import |from \S+ import|print\()/m.test(code) && !/[{;]\s*$/m.test(code)) return "py";
      if (/^\s*(\$ |#!\/|sudo |npm |npx |git |cd |ls |curl |docker |brew |apt )/m.test(code)) return "sh";
      if (/^\s*(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|WITH)\b/im.test(code)) return "sql";
      if (/\b(function|const|let|var|=>|console\.|import .* from|export )/.test(code)) return "js";
      if (/^\s*[\w.#:\[\]-]+\s*\{[\s\S]*:[\s\S]*\}/m.test(code)) return "css";
      if (/\b(fn |let mut |impl |pub fn)/.test(code)) return "rust";
      if (/\b(func |package main|:= )/.test(code)) return "go";
      if (/\b(public|private|class|void|int|#include|std::)\b/.test(code)) return "c";
      return "";
    }

    function highlight(code, lang) {
      lang = (lang || "").toLowerCase();
      var id = ALIAS[lang] || lang;
      if (!id || (!L[id] && ["html", "yaml", "diff"].indexOf(id) < 0)) id = code.length < 50000 ? guess(code) : "";
      if (code.length > 100000) return escapeHtml(code);
      if (id === "html") return markup(code);
      if (id === "yaml") return yaml(code);
      if (id === "diff") return diff(code);
      if (L[id]) return generic(code, L[id]);
      return escapeHtml(code);
    }
    return { highlight: highlight };
  })();

  // =====================================================================
  // Markdown (safe subset: everything is escaped, links limited to http(s)/mailto)
  // =====================================================================
  var MD = (function () {
    var FENCE = /^ {0,3}(\u0060{3,}|~{3,})\s*([^\s\u0060]*)/;
    var LIST = /^( *)([-*+]|\d{1,9}[.)])\s+(.*)$/;
    var HR = /^ {0,3}([-*_])(\s*\1){2,}\s*$/;
    var HEAD = /^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
    var QUOTE = /^ {0,3}>/;
    var TABLE_SEP = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/;

    function safeUrl(u) {
      u = u.trim();
      if (/^(https?:\/\/|mailto:)/i.test(u)) return u;
      if (/^www\./i.test(u)) return "https://" + u;
      return null;
    }
    function link(url, labelHtml) {
      return '<a href="' + escapeHtml(url) + '" target="_blank" rel="noopener noreferrer nofollow">' + labelHtml + "</a>";
    }
    function emphasis(s) {
      s = escapeHtml(s);
      s = s.replace(/\*\*(?=\S)([\s\S]*?\S)\*\*/g, "<strong>$1</strong>").replace(/(^|\W)__(?=\S)([\s\S]*?\S)__(?!\w)/g, "$1<strong>$2</strong>");
      s = s.replace(/(^|[^*\w])\*(?=[^\s*])([^*\n]*?[^\s*])\*(?![*\w])/g, "$1<em>$2</em>").replace(/(^|[^_\w])_(?=[^\s_])([^_\n]*?[^\s_])_(?![_\w])/g, "$1<em>$2</em>");
      s = s.replace(/~~(?=\S)([\s\S]*?\S)~~/g, "<del>$1</del>");
      return s;
    }
    function inline(src) {
      var slots = [];
      function slot(html) { slots.push(html); return "\u0000" + (slots.length - 1) + "\u0000"; }
      var s = src.replace(/\u0000/g, "");
      s = s.replace(/(\u0060+)([^\u0060]|[^\u0060][\s\S]*?[^\u0060])\1(?!\u0060)/g, function (m, t, code) {
        if (/^ .* $/.test(code)) code = code.slice(1, -1);
        return slot("<code>" + escapeHtml(code) + "</code>");
      });
      s = s.replace(/\\([\\\u0060*_{}\[\]()#+\-.!~|>])/g, function (m, c) { return slot(escapeHtml(c)); });
      s = s.replace(/!\[([^\]\n]*)\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g, function (m, alt, url) {
        var u = safeUrl(url);
        return u ? slot(link(u, escapeHtml(alt ? "image: " + alt : url))) : m;
      });
      s = s.replace(/\[([^\]\n]+)\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g, function (m, text, url) {
        var u = safeUrl(url);
        return u ? slot(link(u, emphasis(text))) : m;
      });
      s = s.replace(/<((?:https?:\/\/|mailto:)[^\s<>]+)>/gi, function (m, url) { return slot(link(url, escapeHtml(url))); });
      s = s.replace(/\b((?:https?:\/\/|www\.)[^\s<>\u0000]*[^\s<>\u0000.,;:!?)\]'"*_~])/gi, function (m, url) {
        var u = safeUrl(url);
        return u ? slot(link(u, escapeHtml(url))) : m;
      });
      s = emphasis(s);
      for (var guard = 0; guard < 5 && s.indexOf("\u0000") >= 0; guard++) {
        s = s.replace(/\u0000(\d+)\u0000/g, function (m, i) { return slots[+i]; });
      }
      return s;
    }

    function isBlockStart(lines, i) {
      var l = lines[i];
      return FENCE.test(l) || HEAD.test(l) || HR.test(l) || QUOTE.test(l) || LIST.test(l);
    }

    function codeBlock(code, lang) {
      var label = lang || "text";
      return '<div class="codeblock"><div class="codehead"><span>' + escapeHtml(label) + '</span><button class="icon-btn sm" type="button" data-code-copy data-i="copy" aria-label="Copy code" title="Copy code">' +
        icon("copy") + '</button></div><pre><code>' + HL.highlight(code, lang) + "</code></pre></div>";
    }

    function splitRow(l) {
      l = l.trim();
      if (l[0] === "|") l = l.slice(1);
      if (l[l.length - 1] === "|") l = l.slice(0, -1);
      return l.split("|").map(function (c) { return c.trim(); });
    }

    function table(lines, i) {
      var head = splitRow(lines[i]), aligns = splitRow(lines[i + 1]).map(function (c) {
        return /^:-+:$/.test(c) ? "center" : /^-+:$/.test(c) ? "right" : "";
      });
      function cell(tag, c, k) { return "<" + tag + (aligns[k] ? ' style="text-align:' + aligns[k] + '"' : "") + ">" + inline(c) + "</" + tag + ">"; }
      var html = '<div class="table-wrap"><table><thead><tr>' + head.map(function (c, k) { return cell("th", c, k); }).join("") + "</tr></thead><tbody>";
      i += 2;
      while (i < lines.length && lines[i].indexOf("|") >= 0 && lines[i].trim()) {
        var row = splitRow(lines[i]);
        html += "<tr>" + head.map(function (_, k) { return cell("td", row[k] || "", k); }).join("") + "</tr>";
        i++;
      }
      return { html: html + "</tbody></table></div>", next: i };
    }

    function list(lines, i) {
      var first = lines[i].match(LIST), indent = first[1].length, ordered = /\d/.test(first[2]);
      var start = ordered ? parseInt(first[2], 10) : 1, items = [], cur = null;
      while (i < lines.length) {
        var line = lines[i], m = line.match(LIST);
        if (m && m[1].length === indent && /\d/.test(m[2]) === ordered) { cur = [m[3]]; items.push(cur); i++; continue; }
        if (!line.trim()) {
          var nx = lines[i + 1];
          if (nx !== undefined && nx.trim()) {
            var nm = nx.match(LIST), lead = nx.match(/^ */)[0].length;
            if ((nm && nm[1].length === indent && /\d/.test(nm[2]) === ordered) || lead > indent) { cur.push(""); i++; continue; }
          }
          break;
        }
        var ld = line.match(/^ */)[0].length;
        if (ld > indent) { cur.push(line.slice(Math.min(ld, indent + 2))); i++; continue; }
        if (m || isBlockStart(lines, i)) break;
        cur.push(line); i++;
      }
      var tag = ordered ? "ol" : "ul";
      var html = "<" + tag + (ordered && start !== 1 ? ' start="' + start + '"' : "") + ">";
      items.forEach(function (it) {
        var task = it[0].match(/^\[([ xX])\]\s+(.*)$/), cls = "";
        if (task) { it = [task[2]].concat(it.slice(1)); cls = ' class="task"'; }
        var inner = blocks(it), firstEnd = inner.indexOf("</p>");
        // Tight list items: keep the first paragraph inline so a checkbox or bullet sits on the same line.
        if (inner.indexOf("<p>") === 0 && firstEnd > 0 && it.indexOf("") < 0) inner = inner.slice(3, firstEnd) + inner.slice(firstEnd + 4);
        if (task) inner = '<input type="checkbox" disabled' + (task[1] !== " " ? " checked" : "") + ">" + inner;
        html += "<li" + cls + ">" + inner + "</li>";
      });
      return { html: html + "</" + tag + ">", next: i };
    }

    function blocks(lines, depth) {
      depth = depth || 0;
      var html = "", i = 0;
      while (i < lines.length) {
        var line = lines[i];
        if (!line.trim()) { i++; continue; }
        var f = line.match(FENCE);
        if (f) {
          var ch = f[1][0], len = f[1].length, code = [];
          i++;
          while (i < lines.length) {
            var t = lines[i].trim();
            if (t.length >= len && t.split("").every(function (c) { return c === ch; })) { i++; break; }
            code.push(lines[i]); i++;
          }
          html += codeBlock(code.join("\n"), f[2]);
          continue;
        }
        var hd = line.match(HEAD);
        if (hd) { var n = hd[1].length; html += "<h" + n + ">" + inline(hd[2]) + "</h" + n + ">"; i++; continue; }
        if (HR.test(line)) { html += "<hr>"; i++; continue; }
        if (QUOTE.test(line) && depth < 8) {
          var q = [];
          while (i < lines.length && (QUOTE.test(lines[i]) || (lines[i].trim() && q.length && !isBlockStart(lines, i)))) {
            q.push(lines[i].replace(/^ {0,3}> ?/, "")); i++;
          }
          html += "<blockquote>" + blocks(q, depth + 1) + "</blockquote>";
          continue;
        }
        if (LIST.test(line) && depth < 8) { var r = list(lines, i); html += r.html; i = r.next; continue; }
        if (line.indexOf("|") >= 0 && i + 1 < lines.length && TABLE_SEP.test(lines[i + 1]) && lines[i + 1].indexOf("-") >= 0) {
          var tb = table(lines, i); html += tb.html; i = tb.next; continue;
        }
        var p = [line];
        i++;
        while (i < lines.length && lines[i].trim() && !isBlockStart(lines, i)) { p.push(lines[i]); i++; }
        html += "<p>" + inline(p.join("\n")).replace(/\n/g, "<br>") + "</p>";
      }
      return html;
    }

    function render(text) { return blocks(String(text).replace(/\r\n?/g, "\n").split("\n")); }
    return { render: render };
  })();

  // =====================================================================
  // Clips (messages): validation & wire format
  // =====================================================================
  function validClip(c) {
    if (!c || typeof c.id !== "string" || !c.id || c.id.length > 64) return null;
    var v = { id: c.id, from: String(c.from || "anon").slice(0, 30), ts: Number(c.ts) || Date.now() };
    if (typeof c.dev === "string" && c.dev.length <= 32) v.dev = c.dev;
    if (typeof c.rx === "number") v.rx = c.rx; // when this device got it (local clock)
    if (c.kind === "image") {
      var mime = String(c.mime || "");
      if (!IMAGE_TYPES[mime]) return null;
      var blob = c.blob instanceof Blob ? c.blob : null;
      if (!blob && typeof c.b64 === "string" && c.b64.length <= MAX_IMAGE_B64) {
        try { blob = new Blob([fromB64(c.b64)], { type: mime }); } catch (e) { return null; }
      }
      if (!blob || !blob.size || blob.size > MAX_IMAGE_BYTES) return null;
      v.kind = "image"; v.blob = blob; v.mime = mime;
      v.w = Math.max(0, c.w | 0); v.h = Math.max(0, c.h | 0);
      v.name = String(c.name || "photo").slice(0, 100);
      return v;
    }
    if (typeof c.text !== "string" || !c.text || c.text.length > MAX_TEXT) return null;
    v.kind = "text"; v.text = c.text;
    return v;
  }
  async function toWire(c) {
    var base = { id: c.id, from: c.from, ts: c.ts, dev: c.dev };
    if (c.kind !== "image") { base.text = c.text; return base; }
    base.kind = "image"; base.mime = c.mime; base.w = c.w; base.h = c.h; base.name = c.name;
    base.b64 = toB64(new Uint8Array(await c.blob.arrayBuffer()));
    return base;
  }

  // =====================================================================
  // Local storage (IndexedDB, this device only)
  // =====================================================================
  var dbPromise = null;
  function db() {
    if (!dbPromise) dbPromise = new Promise(function (resolve, reject) {
      var req = indexedDB.open("clipboard-room", 1);
      req.onupgradeneeded = function () { req.result.createObjectStore("clips", { keyPath: "key" }).createIndex("room", "room"); };
      req.onsuccess = function () { resolve(req.result); };
      req.onerror = function () { reject(req.error); };
    });
    return dbPromise;
  }
  async function tx(mode, fn) {
    var d = await db();
    return new Promise(function (resolve, reject) {
      var t = d.transaction("clips", mode), result = fn(t.objectStore("clips"));
      t.oncomplete = function () { resolve(result && "result" in result ? result.result : undefined); };
      t.onerror = function () { reject(t.error); };
      t.onabort = function () { reject(t.error); };
    });
  }
  function dbPut(room, c) {
    return tx("readwrite", function (s) { s.put({ key: room + ":" + c.id, room: room, clip: c }); })
      .catch(function () { toast("Couldn't save on this device. Storage may be full"); });
  }
  function dbDelete(room, ids) { return tx("readwrite", function (s) { ids.forEach(function (id) { s.delete(room + ":" + id); }); }).catch(function () {}); }
  function dbClear(room) {
    return tx("readwrite", function (s) {
      var req = s.index("room").openKeyCursor(IDBKeyRange.only(room));
      req.onsuccess = function () { var cur = req.result; if (cur) { s.delete(cur.primaryKey); cur.continue(); } };
    }).catch(function () {});
  }
  async function dbRooms() {
    try {
      return await new Promise(function (resolve) {
        db().then(function (d) {
          var out = [], req = d.transaction("clips", "readonly").objectStore("clips").index("room").openKeyCursor(null, "nextunique");
          req.onsuccess = function () { var c = req.result; if (c) { out.push(c.key); c.continue(); } else resolve(out); };
          req.onerror = function () { resolve(out); };
        }, function () { resolve([]); });
      });
    } catch (e) { return []; }
  }
  // Delete this room's messages that this device received before the cutoff (local clock).
  function dbExpire(room, cutoff) {
    var removed = [];
    return tx("readwrite", function (s) {
      var req = s.index("room").openCursor(IDBKeyRange.only(room));
      req.onsuccess = function () {
        var cur = req.result;
        if (!cur) return;
        var c = cur.value.clip || {};
        if ((c.rx || c.ts || 0) < cutoff) { removed.push(c.id); cur.delete(); }
        cur.continue();
      };
    }).then(function () { return removed; }, function () { return removed; });
  }
  async function dbLoad(room) {
    try {
      var rows = await tx("readonly", function (s) { return s.index("room").getAll(IDBKeyRange.only(room)); });
      return (rows || []).map(function (r) { return validClip(r.clip); }).filter(Boolean);
    } catch (e) { return []; }
  }
  function readLocalList(key) {
    try { var v = JSON.parse(localStorage.getItem(key) || "[]"); return Array.isArray(v) ? v : []; } catch (e) { return []; }
  }

  // =====================================================================
  // State
  // =====================================================================
  var session = null, token = 0;       // session = { secret, id, key }
  var ws = null, retry = 0, pingTimer = null, reconnectTimer = null, connectedOnce = false;
  var peers = {};                      // peer id -> { id, name, ready, chunks }
  var asked = {};
  var clips = [];                      // oldest first
  var events = [];                     // ephemeral timeline items: { id, ts, kind: "info" | "prompt", ... }
  var urls = {}, mdCache = {};
  var outChain = Promise.resolve(), inChain = Promise.resolve();
  var pending = [];                    // attachments waiting in the composer
  var unread = 0, flashId = null;

  function isMine(c) { return c.dev ? c.dev === deviceId : c.from === getName(); }
  function who(c) { return c.dev || c.from; }

  function addEvent(ev) {
    ev.id = ev.id || "ev-" + rand(8);
    ev.ts = ev.ts || Date.now();
    events.push(ev);
    if (events.length > 60) events = events.slice(-60);
    render();
    return ev;
  }
  function removeEvent(id) { events = events.filter(function (e) { return e.id !== id; }); render(); }

  function mergeClips(list, opts) {
    opts = opts || {};
    var room = session.id, have = {}, added = [];
    clips.forEach(function (c) { have[c.id] = true; });
    list.forEach(function (c) {
      var v = validClip(c);
      if (v && !have[v.id]) { if (!v.rx) v.rx = Date.now(); clips.push(v); have[v.id] = true; added.push(v); }
    });
    if (!added.length) return 0;
    clips.sort(function (a, b) { return a.ts - b.ts; });
    var dropped = clips.length > MAX_MESSAGES ? clips.slice(0, clips.length - MAX_MESSAGES) : [];
    if (dropped.length) clips = clips.slice(dropped.length);
    var keep = {};
    clips.forEach(function (c) { keep[c.id] = true; });
    added.forEach(function (c) { if (keep[c.id] && !opts.noSave) dbPut(room, c); });
    if (dropped.length) { dbDelete(room, dropped.map(function (c) { return c.id; })); dropped.forEach(function (c) { forget(c.id); }); }
    if (opts.flash) flashId = opts.flash;
    render({ incoming: opts.incoming, scroll: opts.scroll });
    return added.filter(function (c) { return keep[c.id]; }).length;
  }
  function removeClips(ids) {
    var gone = clips.filter(function (c) { return ids.indexOf(c.id) >= 0; }).map(function (c) { return c.id; });
    if (!gone.length) return;
    clips = clips.filter(function (c) { return gone.indexOf(c.id) < 0; });
    dbDelete(session.id, gone);
    gone.forEach(forget);
    render();
  }
  function clearClips() {
    clips = [];
    dbClear(session.id);
    Object.keys(urls).forEach(forget);
    mdCache = {};
    render();
  }
  function forget(id) { if (urls[id]) { URL.revokeObjectURL(urls[id]); delete urls[id]; } delete mdCache[id]; }
  function urlFor(c) { if (!urls[c.id]) urls[c.id] = URL.createObjectURL(c.blob); return urls[c.id]; }

  async function migrateOld(s) {
    var lsKey = "clips:" + s.id; // text-only encrypted version
    if (localStorage.getItem(lsKey) !== null) { mergeClips(readLocalList(lsKey), { scroll: true }); localStorage.removeItem(lsKey); }
    if (!LEGACY_RE.test(s.secret)) return;
    var oldKey = "clips:" + s.secret; // WebRTC version
    if (localStorage.getItem(oldKey) !== null) {
      var n = mergeClips(readLocalList(oldKey), { scroll: true });
      localStorage.removeItem(oldKey);
      if (n) addEvent({ kind: "info", html: "Moved <b>" + n + "</b> messages saved by the previous version" });
    }
  }

  // Clips stored on the server by the very first version. Only on request, because it sends the room code to the server.
  async function importFromOldServer() {
    var s = session;
    if (!s || !LEGACY_RE.test(s.secret)) return;
    try {
      var res = await fetch("/legacy/" + encodeURIComponent(s.secret));
      var list = res.ok ? await res.json() : [];
      if (session !== s) return;
      localStorage.setItem("legacy-checked:" + s.secret, "1");
      if (!Array.isArray(list) || !list.length) { toast("Nothing to import for this room"); return; }
      var n = mergeClips(list, { scroll: true });
      await fetch("/legacy/" + encodeURIComponent(s.secret), { method: "POST" });
      addEvent({ kind: "info", html: "Imported <b>" + n + "</b> messages from the old server storage. The server copy was deleted" });
    } catch (e) { toast("Import failed"); }
  }

  // =====================================================================
  // Expiry: once everyone has left a room for an hour, its messages are deleted everywhere
  // =====================================================================
  var EXPIRE_NOTE = "When everyone leaves a room, its messages are deleted from every device after 1 hour.";
  function cutoffLocal(expiredBefore, serverNow) {
    if (!expiredBefore) return 0;
    var offset = (serverNow || Date.now()) - Date.now(); // server clock minus ours
    return expiredBefore - offset;
  }
  // In-memory list is filtered synchronously, so expired messages can't be offered as history.
  function applyExpiry(roomId, expiredBefore, serverNow) {
    var cutoff = cutoffLocal(expiredBefore, serverNow), n = 0;
    if (!cutoff) return Promise.resolve(0);
    if (session && session.id === roomId) {
      var before = clips.length;
      clips = clips.filter(function (c) { if ((c.rx || c.ts) < cutoff) { forget(c.id); return false; } return true; });
      n = before - clips.length;
      if (n) addEvent({ kind: "info", html: "Everyone had left this room for over an hour, so " + n + " earlier message" + (n === 1 ? " was" : "s were") + " deleted" });
    }
    return dbExpire(roomId, cutoff).then(function (r) { return Math.max(n, r.length); });
  }
  // Check every room this device has messages for (rooms you haven't opened in a while too).
  var sweeping = false;
  async function sweepExpired() {
    if (sweeping || !navigator.onLine) return;
    sweeping = true;
    try {
      var rooms = await dbRooms();
      for (var i = 0; i < rooms.length; i++) {
        if (!/^[a-f0-9]{32}$/.test(rooms[i]) || (session && session.id === rooms[i])) continue;
        try {
          var res = await fetch("/status/" + rooms[i], { cache: "no-store" });
          if (!res.ok) continue;
          var st = await res.json();
          if (st.expiredBefore) await applyExpiry(rooms[i], st.expiredBefore, st.now);
        } catch (e) {}
      }
    } finally { sweeping = false; }
  }

  // =====================================================================
  // Images
  // =====================================================================
  function canvasBlob(canvas, type, q) { return new Promise(function (r) { canvas.toBlob(r, type, q); }); }
  async function prepareImage(file) {
    var type = file.type || "";
    if (type === "image/gif") {
      if (file.size > MAX_IMAGE_BYTES) throw new Error("GIF is larger than " + fmtSize(MAX_IMAGE_BYTES));
      var g = await createImageBitmap(file).catch(function () { return null; });
      return { blob: file, mime: "image/gif", w: g ? g.width : 0, h: g ? g.height : 0 };
    }
    var bmp;
    try { bmp = await createImageBitmap(file); } catch (e) { throw new Error("This browser can't read that image format"); }
    var w = bmp.width, hh = bmp.height, scale = Math.min(1, MAX_DIM / Math.max(w, hh));
    if (type === "image/png" && scale === 1 && file.size <= 3 * 1024 * 1024) return { blob: file, mime: "image/png", w: w, h: hh };
    var cw = Math.max(1, Math.round(w * scale)), ch = Math.max(1, Math.round(hh * scale));
    var canvas = h("canvas");
    canvas.width = cw; canvas.height = ch;
    var ctx = canvas.getContext("2d");
    ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, cw, ch);
    ctx.drawImage(bmp, 0, 0, cw, ch);
    if (bmp.close) bmp.close();
    var out = await canvasBlob(canvas, "image/jpeg", JPEG_QUALITY);
    for (var q = 0.7; out && out.size > MAX_IMAGE_BYTES && q > 0.3; q -= 0.15) out = await canvasBlob(canvas, "image/jpeg", q);
    if (!out || out.size > MAX_IMAGE_BYTES) throw new Error("Image is too large");
    return { blob: out, mime: "image/jpeg", w: cw, h: ch };
  }
  async function toPng(blob) {
    var bmp = await createImageBitmap(blob), canvas = h("canvas");
    canvas.width = bmp.width; canvas.height = bmp.height;
    canvas.getContext("2d").drawImage(bmp, 0, 0);
    return canvasBlob(canvas, "image/png");
  }
  async function copyImage(c) {
    if (!navigator.clipboard || !navigator.clipboard.write || !window.ClipboardItem) return false;
    try {
      await navigator.clipboard.write([new ClipboardItem({ "image/png": c.mime === "image/png" ? c.blob : toPng(c.blob) })]);
      return true;
    } catch (e) { return false; }
  }
  function saveImage(c) {
    var a = h("a", { href: urlFor(c), download: (c.name.replace(/[.][^.]*$/, "") || "photo") + "." + IMAGE_TYPES[c.mime] });
    document.body.appendChild(a); a.click(); a.remove();
  }

  // =====================================================================
  // Rendering: timeline
  // =====================================================================
  var scroller = $("scroller"), list = $("messages");
  function nearBottom() { return scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 120; }
  function scrollBottom() { scroller.scrollTop = scroller.scrollHeight; $("jump").classList.add("hidden"); }
  scroller.addEventListener("scroll", function () { if (nearBottom()) $("jump").classList.add("hidden"); });
  $("jump").onclick = scrollBottom;

  function actionBtn(name, label, fn) {
    var b = h("button", { class: "icon-btn sm", type: "button", "aria-label": label, title: label, "data-i": name, html: icon(name) });
    b.addEventListener("click", function (e) { e.stopPropagation(); fn(b); });
    return b;
  }

  // Long messages are cut to CLAMP_PX (same as .msg-text.clamped) with a "Read more" button.
  // Ones only slightly taller than that are shown whole.
  var CLAMP_PX = 320, CLAMP_SLACK = 80, expanded = {}, clampWidth = 0;
  function clampLong() {
    var rows = Array.from(list.querySelectorAll(".msg-text")).map(function (el) {
      return { el: el, long: el.scrollHeight > CLAMP_PX + CLAMP_SLACK };
    });
    rows.forEach(function (r) {
      var open = !!expanded[r.el.closest(".msg").dataset.id], more = r.el.nextElementSibling;
      r.el.classList.toggle("clamped", r.long && !open);
      more.classList.toggle("hidden", !r.long);
      more.textContent = open ? "Show less" : "Read more";
      more.setAttribute("aria-expanded", String(open));
    });
  }
  function toggleLong(id, bubble) {
    var view = scroller.getBoundingClientRect().top, top = bubble.getBoundingClientRect().top;
    if (expanded[id]) { delete expanded[id]; top = Math.max(top, view + 8); } // don't lose the message when it shrinks
    else expanded[id] = true;
    clampLong();
    scroller.scrollTop += bubble.getBoundingClientRect().top - top;
  }
  // Heights depend on the width (rotation, resize, or the room becoming visible).
  new ResizeObserver(function () {
    if (list.clientWidth === clampWidth) return;
    clampWidth = list.clientWidth;
    var stick = nearBottom();
    clampLong();
    if (stick) scrollBottom();
  }).observe(list);

  // ---------- Selecting messages ----------
  var selected = null; // { clip id: true } while selecting, otherwise null
  function setSelecting(on) { selected = on ? {} : null; syncSelection(); }
  function syncSelection() {
    if (selected) {
      var keep = {};
      clips.forEach(function (c) { if (selected[c.id]) keep[c.id] = true; }); // some may have expired or been deleted
      selected = clips.length ? keep : null;
    }
    var n = selected ? Object.keys(selected).length : 0;
    $("chat").classList.toggle("selecting", !!selected);
    $("selectBtn").disabled = !clips.length;
    $("selectBtn").setAttribute("aria-pressed", String(!!selected));
    $("selectCount").textContent = n ? n + " selected" : "Select messages";
    $("selectAll").textContent = n && n === clips.length ? "Select none" : "Select all";
    $("selectDelete").disabled = !n;
    list.querySelectorAll(".msg").forEach(function (el) {
      var on = !!(selected && selected[el.dataset.id]);
      el.classList.toggle("selected", on);
      el.querySelector(".msg-check").setAttribute("aria-checked", String(on));
    });
  }
  // While selecting, a click anywhere on a message toggles it (links, photos and code buttons don't fire).
  // "Read more" still works, so a message can be checked before it's deleted.
  list.addEventListener("click", function (e) {
    var el = selected && e.target.closest(".msg");
    if (!el || e.target.closest(".read-more")) return;
    e.preventDefault(); e.stopPropagation();
    if (selected[el.dataset.id]) delete selected[el.dataset.id]; else selected[el.dataset.id] = true;
    syncSelection();
  }, true);
  $("selectBtn").onclick = function () { setSelecting(!selected); };
  $("selectCancel").onclick = function () { setSelecting(false); };
  $("selectAll").onclick = function () {
    var all = Object.keys(selected).length === clips.length;
    selected = {};
    if (!all) clips.forEach(function (c) { selected[c.id] = true; });
    syncSelection();
  };
  $("selectDelete").onclick = function () { confirmDelete(clips.filter(function (c) { return selected[c.id]; })); };

  function messageEl(c, mine, grouped) {
    var bubble;
    if (c.kind === "image") {
      var img = h("img", { src: urlFor(c), alt: c.name, loading: "lazy", decoding: "async" });
      if (c.w && c.h) { // fit in 420x420; the CSS max-width shrinks it further on narrow screens
        var fit = Math.min(1, 420 / c.w, 420 / c.h);
        img.width = Math.max(1, Math.round(c.w * fit)); img.height = Math.max(1, Math.round(c.h * fit));
      }
      img.addEventListener("click", function () { openLightbox(c); });
      bubble = h("div", { class: "bubble image" }, [img]);
    } else {
      var body;
      if (settings.markdown) {
        if (!mdCache[c.id]) mdCache[c.id] = MD.render(c.text);
        body = h("div", { class: "msg-text md", html: mdCache[c.id] });
      } else {
        body = h("div", { class: "msg-text plain", text: c.text });
      }
      // clampLong() reveals the button if the message turns out to be too tall.
      var more = h("button", { class: "read-more hidden", type: "button" });
      more.addEventListener("click", function () { toggleLong(c.id, bubble); });
      bubble = h("div", { class: "bubble" }, [body, more]);
    }
    bubble.title = fmtFull(c.ts);
    var actions = h("div", { class: "msg-actions" }, [
      actionBtn("copy", c.kind === "image" ? "Copy image" : "Copy text", async function (b) {
        var ok = c.kind === "image" ? await copyImage(c) : await copyText(c.text);
        if (ok) flashIcon(b); else toast(c.kind === "image" ? "This browser can't copy images. Use Save instead" : "Couldn't copy. Select the text instead");
      }),
      c.kind === "image" ? actionBtn("download", "Save image", function () { saveImage(c); }) : null,
      actionBtn("trash", "Delete from this device", function () { confirmDelete([c]); })
    ]);
    var head = grouped ? null : h("div", { class: "msg-head" }, [
      mine ? null : h("span", { class: "msg-name", text: c.from }),
      h("span", { class: "msg-time", text: fmtTime(c.ts) })
    ]);
    return h("div", { class: "msg" + (mine ? " mine" : "") + (grouped ? " grouped" : "") + (c.id === flashId ? " flash" : ""), "data-id": c.id }, [
      h("button", { class: "msg-check", type: "button", role: "checkbox", "aria-checked": "false", "aria-label": "Select message", html: icon("check") }),
      mine ? null : (grouped ? h("div", { class: "avatar-space" }) : avatar(c.from)),
      h("div", { class: "msg-body" }, [head, h("div", { class: "bubble-row" }, [bubble, actions])])
    ]);
  }

  function eventEl(ev) {
    if (ev.kind === "prompt") {
      var p = peers[ev.peer];
      var name = p ? p.name : "Someone";
      return h("div", { class: "prompt" }, [
        h("div", { class: "prompt-top" }, [
          avatar(name),
          h("div", {}, [
            h("div", { html: "<b>" + escapeHtml(name) + "</b> joined the room" }),
            h("div", { class: "caption", text: "Share the last " + historySummary() + " from this device with them?" })
          ])
        ]),
        h("div", { class: "prompt-actions" }, [
          h("button", { class: "btn ghost", type: "button", text: "Not now", onclick: function () { removeEvent(ev.id); } }),
          h("button", { class: "btn primary", type: "button", text: "Share history", onclick: function () { removeEvent(ev.id); if (peers[ev.peer]) shareHistory(peers[ev.peer]); } })
        ])
      ]);
    }
    return h("div", { class: "event", html: ev.html });
  }

  function emptyState() {
    return h("div", { class: "empty" }, [
      h("div", { class: "em-icon", html: icon("clip") }),
      h("h3", { text: "No messages yet" }),
      h("p", { text: "Open this room on another device, then paste text or a photo here. It shows up there instantly. " + EXPIRE_NOTE }),
      h("button", { class: "btn primary", type: "button", html: icon("userPlus") + "Invite a device", onclick: openInvite })
    ]);
  }

  function render(opts) {
    opts = opts || {};
    if (!session && !clips.length) { list.innerHTML = ""; syncSelection(); return; }
    var stick = opts.scroll || nearBottom();
    var items = clips.map(function (c) { return { ts: c.ts, c: c }; })
      .concat(events.map(function (e) { return { ts: e.ts, e: e }; }))
      .sort(function (a, b) { return a.ts - b.ts; });
    list.innerHTML = "";
    if (!clips.length) list.append(emptyState());
    var lastDay = "", prev = null;
    items.forEach(function (it) {
      var d = dayKey(it.ts);
      if (d !== lastDay && it.c) { list.append(h("div", { class: "day", text: dayLabel(it.ts) })); lastDay = d; prev = null; }
      if (it.e) { list.append(eventEl(it.e)); prev = null; return; }
      var c = it.c, mine = isMine(c);
      var grouped = !!prev && prev.mine === mine && prev.who === who(c) && c.ts - prev.ts < GROUP_MS;
      list.append(messageEl(c, mine, grouped));
      prev = { mine: mine, who: who(c), ts: c.ts };
    });
    flashId = null;
    syncSelection();
    clampLong();
    if (stick) requestAnimationFrame(scrollBottom);
    else if (opts.incoming) $("jump").classList.remove("hidden");
  }

  // Copy buttons inside code blocks
  list.addEventListener("click", function (e) {
    var b = e.target.closest("[data-code-copy]");
    if (!b) return;
    var code = b.closest(".codeblock").querySelector("pre").innerText.replace(/\n$/, "");
    copyText(code).then(function (ok) { if (ok) flashIcon(b); });
  });

  function renderPresence() {
    var online = !!(ws && ws.readyState === 1 && session);
    var ready = Object.keys(peers).filter(function (id) { return peers[id].ready; }).map(function (id) { return peers[id]; });
    $("dot").className = "dot " + (online ? "on" : "wait");
    $("presenceText").textContent = !session ? "Unlocking…" : !online ? "Reconnecting…"
      : ready.length ? (ready.length + 1) + " online · encrypted" : "Only you · encrypted";
    var stack = $("avatarStack");
    stack.innerHTML = "";
    [getName()].concat(ready.map(function (p) { return p.name; })).slice(0, 4).forEach(function (n) { stack.append(avatar(n)); });
    $("memberCount").textContent = String(ready.length + 1);
    if (openMembers.refresh) openMembers.refresh();
  }

  // =====================================================================
  // Encrypted messaging over the relay
  // =====================================================================
  function send(obj, to) {
    var s = session, sock = ws, t = token;
    if (!s || !sock) return;
    outChain = outChain.then(async function () {
      var str = JSON.stringify(await obj), parts = [];
      if (str.length <= CHUNK) parts.push(str);
      else {
        var mid = rand(8), n = Math.ceil(str.length / CHUNK);
        for (var i = 0; i < n; i++) parts.push(JSON.stringify({ t: "chunk", mid: mid, i: i, n: n, d: str.slice(i * CHUNK, (i + 1) * CHUNK) }));
      }
      for (var j = 0; j < parts.length; j++) {
        var data = await encrypt(s.key, parts[j]);
        while (sock.readyState === 1 && sock.bufferedAmount > MAX_WS_BUFFER) await sleep(50);
        if (t !== token || sock.readyState !== 1) return;
        var frame = { type: "send", data: data };
        if (to) frame.to = to;
        sock.send(JSON.stringify(frame));
      }
    }).catch(function (e) { console.warn("send", e); });
  }

  function receive(from, data) {
    var s = session, t = token;
    inChain = inChain.then(async function () {
      var plain = await decrypt(s.key, data);
      if (plain === null || t !== token) return;
      var p = peers[from] || addPeer(from), msg;
      try { msg = JSON.parse(plain); } catch (e) { return; }
      if (msg.t === "chunk") {
        if (typeof msg.mid !== "string" || !(msg.n > 0 && msg.n < 5000)) return;
        var buf = p.chunks[msg.mid];
        if (!buf) { buf = p.chunks[msg.mid] = { n: msg.n, parts: [], got: 0 }; if (msg.n >= 8) toast("Receiving from " + p.name + "…"); }
        if (buf.parts[msg.i] === undefined) { buf.parts[msg.i] = String(msg.d); buf.got++; }
        if (buf.got !== buf.n) return;
        delete p.chunks[msg.mid];
        try { msg = JSON.parse(buf.parts.join("")); } catch (e) { return; }
      }
      handle(p, msg);
    }).catch(function (e) { console.warn("receive", e); });
  }

  function notify(p, c) {
    if (!document.hidden) return;
    unread++;
    updateTitle();
    if (settings.notify && "Notification" in window && Notification.permission === "granted") {
      try { new Notification(p.name, { body: c.kind === "image" ? "Sent a photo" : c.text.slice(0, 140), tag: "clipboard-" + session.id, silent: false }); } catch (e) {}
    }
  }

  function handle(p, msg) {
    if (msg.t === "hello") {
      p.name = String(msg.name || "anon").slice(0, 30);
      p.dev = typeof msg.dev === "string" ? msg.dev.slice(0, 32) : "";
      if (msg.reply) send({ t: "hello", name: getName(), dev: deviceId }, p.id);
      // Names are unique per room. Whoever joined later has to pick another one.
      if (p.older && p.dev !== deviceId && sameName(p.name, getName())) promptNameTaken();
      if (!p.ready) {
        p.ready = true;
        if (connectedOnce) addEvent({ kind: "info", html: "<b>" + escapeHtml(p.name) + "</b> joined" });
        onPeerReady(p);
      }
      renderPresence();
    } else if (msg.t === "name") {
      var old = p.name;
      p.name = String(msg.name || "anon").slice(0, 30);
      if (old !== p.name && p.ready) addEvent({ kind: "info", html: "<b>" + escapeHtml(old) + "</b> is now <b>" + escapeHtml(p.name) + "</b>" });
      renderPresence();
    } else if (msg.t === "clip") {
      if (msg.clip && msg.clip.kind === "image" && !settings.photos) {
        addEvent({ kind: "info", html: "Blocked a photo from <b>" + escapeHtml(p.name) + "</b>. Photos are turned off in settings" });
        return;
      }
      var v = validClip(msg.clip);
      if (v && mergeClips([v], { incoming: true, flash: v.id })) notify(p, v);
    } else if (msg.t === "history" && Array.isArray(msg.clips)) {
      var incoming = msg.clips.slice(-HISTORY_LIMIT).filter(function (c) { return settings.photos || !c || c.kind !== "image"; });
      var n = mergeClips(incoming, { scroll: true });
      addEvent({ kind: "info", html: n ? "<b>" + escapeHtml(p.name) + "</b> shared " + n + " earlier message" + (n === 1 ? "" : "s") : "<b>" + escapeHtml(p.name) + "</b> shared history. Nothing new" });
    }
  }

  // ---------- History sharing ----------
  function historyItems() {
    var allowPhotos = settings.photos && settings.historyPhotos;
    return clips.filter(function (c) { return allowPhotos || c.kind !== "image"; }).slice(-HISTORY_LIMIT);
  }
  function historySummary() {
    var items = historyItems(), photos = 0, bytes = 0;
    items.forEach(function (c) { if (c.kind === "image") { photos++; bytes += c.blob.size; } });
    var texts = items.length - photos, parts = [];
    if (texts) parts.push(texts + " message" + (texts === 1 ? "" : "s"));
    if (photos) parts.push(photos + " photo" + (photos === 1 ? "" : "s") + " (" + fmtSize(bytes) + ")");
    return parts.join(" and ") || "0 messages";
  }
  function shareHistory(p) {
    var items = historyItems();
    if (!items.length) return;
    send(Promise.all(items.map(toWire)).then(function (l) { return { t: "history", clips: l }; }), p.id);
    toast("Sharing " + historySummary() + " with " + p.name);
  }
  function onPeerReady(p) {
    if (asked[p.id] || !historyItems().length || settings.history === "never") return;
    asked[p.id] = true;
    if (settings.history === "always") shareHistory(p);
    else addEvent({ kind: "prompt", peer: p.id, id: "prompt-" + p.id });
  }

  // =====================================================================
  // Room connection
  // =====================================================================
  function addPeer(id) { var p = { id: id, name: "Someone", ready: false, chunks: {} }; peers[id] = p; return p; }
  function removePeer(id, announce) {
    var p = peers[id];
    delete peers[id];
    events = events.filter(function (e) { return !(e.kind === "prompt" && e.peer === id); });
    if (announce && p && p.ready) addEvent({ kind: "info", html: "<b>" + escapeHtml(p.name) + "</b> left" });
    else render();
  }
  function clearPeers() { Object.keys(peers).forEach(function (id) { delete peers[id]; }); events = events.filter(function (e) { return e.kind !== "prompt"; }); }

  function onServerMessage(msg) {
    if (msg.type === "msg") { receive(msg.from, msg.data); return; }
    if (msg.type === "welcome") {
      clearPeers();
      if (msg.expiredBefore && session) applyExpiry(session.id, msg.expiredBefore, msg.now);
      (msg.peers || []).forEach(function (id) { addPeer(id).older = true; }); // already here before us
      send({ t: "hello", name: getName(), dev: deviceId, reply: true });
      setTimeout(function () { connectedOnce = true; }, 1500);
      render();
    } else if (msg.type === "peer-join") {
      delete peers[msg.id];
      addPeer(msg.id);
    } else if (msg.type === "peer-leave") {
      removePeer(msg.id, true);
    }
    renderPresence();
  }

  function connect() {
    clearTimeout(reconnectTimer);
    if (!session) return;
    var proto = location.protocol === "https:" ? "wss:" : "ws:";
    var sock = new WebSocket(proto + "//" + location.host + "/ws/" + session.id + "?peer=" + myId);
    ws = sock;
    renderPresence();
    sock.onopen = function () {
      retry = 0;
      clearInterval(pingTimer);
      pingTimer = setInterval(function () { if (sock.readyState === 1) sock.send("ping"); }, 25000);
      renderPresence();
    };
    sock.onmessage = function (ev) {
      if (ws !== sock || ev.data === "pong") return;
      var msg;
      try { msg = JSON.parse(ev.data); } catch (e) { return; }
      onServerMessage(msg);
    };
    sock.onclose = function (ev) {
      clearInterval(pingTimer);
      if (ws !== sock || !session) return;
      if (ev.code === 4000) { myId = rand(16); sessionStorage.setItem("clip-peer", myId); }
      clearPeers();
      renderPresence();
      render();
      reconnectTimer = setTimeout(connect, Math.min(10000, 500 * Math.pow(2, retry++)));
    };
  }
  function disconnect() {
    clearTimeout(reconnectTimer);
    clearInterval(pingTimer);
    var s = ws;
    ws = null;
    if (s) s.close();
    clearPeers();
  }

  // =====================================================================
  // Composer
  // =====================================================================
  var input = $("input");
  function newId() { return Date.now().toString(36) + "-" + rand(6); }
  function othersOnline() { return Object.keys(peers).filter(function (id) { return peers[id].ready; }).length; }

  function autoGrow() {
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, window.innerHeight * 0.4) + "px";
    $("sendBtn").disabled = !input.value.trim() && !pending.length;
  }
  function updateHints() {
    $("hintLeft").textContent = settings.markdown ? "Markdown supported" : "Plain text";
    $("hintKeys").innerHTML = settings.enterSends ? "<kbd>Enter</kbd> to send · <kbd>Shift</kbd>+<kbd>Enter</kbd> new line" : "<kbd>Ctrl</kbd>+<kbd>Enter</kbd> to send";
    $("attachBtn").classList.toggle("hidden", !settings.photos);
    input.placeholder = settings.photos ? "Message, or paste a photo" : "Message";
  }

  function renderTray() {
    var tray = $("tray");
    tray.innerHTML = "";
    tray.classList.toggle("hidden", !pending.length);
    pending.forEach(function (p, idx) {
      tray.append(h("div", { class: "thumb" }, [
        h("img", { src: p.url, alt: "" }),
        h("button", { type: "button", "aria-label": "Remove", html: icon("x"), onclick: function () { URL.revokeObjectURL(p.url); pending.splice(idx, 1); renderTray(); autoGrow(); } })
      ]));
    });
    autoGrow();
  }
  function attach(files) {
    if (!session) return;
    if (!settings.photos) { toast("Photos are turned off in settings"); return; }
    var imgs = Array.prototype.filter.call(files, function (f) { return f && (f.type || "").indexOf("image/") === 0; });
    if (!imgs.length) { toast("Only images can be attached"); return; }
    if (selected) setSelecting(false); // bring the composer back
    imgs.forEach(function (f) { pending.push({ file: f, url: URL.createObjectURL(f) }); });
    renderTray();
    input.focus();
  }

  async function sendAll() {
    if (!session) return;
    var text = input.value, files = pending.slice(), s = session;
    if (!text.trim() && !files.length) return;
    if (text.length > MAX_TEXT) { toast("Message is too long (max " + MAX_TEXT.toLocaleString() + " characters)"); return; }
    input.value = "";
    pending = [];
    renderTray();
    var sentAny = false;
    if (text.trim()) {
      var clip = validClip({ id: newId(), text: text, from: getName(), dev: deviceId, ts: Date.now() });
      mergeClips([clip], { scroll: true });
      send(toWire(clip).then(function (w) { return { t: "clip", clip: w }; }));
      sentAny = true;
    }
    for (var i = 0; i < files.length; i++) {
      try {
        if (files.length > 1 || files[i].file.size > 1024 * 1024) toast("Preparing photo" + (files.length > 1 ? " " + (i + 1) + " of " + files.length : "") + "…");
        var img = await prepareImage(files[i].file);
        if (session !== s) return;
        var ic = validClip({ id: newId(), kind: "image", blob: img.blob, mime: img.mime, w: img.w, h: img.h, name: files[i].file.name || "photo", from: getName(), dev: deviceId, ts: Date.now() });
        if (!ic) throw new Error("Image is too large");
        mergeClips([ic], { scroll: true });
        send(toWire(ic).then(function (w) { return { t: "clip", clip: w }; }));
        sentAny = true;
      } catch (e) {
        toast((files[i].file.name || "Image") + ": " + e.message);
      } finally {
        URL.revokeObjectURL(files[i].url);
      }
    }
    if (sentAny && !othersOnline()) toast("Saved on this device. Nobody else is in the room right now");
  }

  input.addEventListener("input", autoGrow);
  input.addEventListener("keydown", function (e) {
    if (e.key !== "Enter" || e.isComposing) return;
    var mod = e.ctrlKey || e.metaKey;
    if ((settings.enterSends && !e.shiftKey) || mod) { e.preventDefault(); sendAll(); }
  });
  $("sendBtn").onclick = sendAll;
  $("attachBtn").onclick = function () { $("fileInput").click(); };
  $("fileInput").onchange = function () { var f = Array.prototype.slice.call(this.files || []); this.value = ""; attach(f); };

  function imageFiles(dt) {
    var out = [];
    if (dt && dt.items) {
      for (var i = 0; i < dt.items.length; i++) {
        var it = dt.items[i];
        if (it.kind === "file" && (it.type || "").indexOf("image/") === 0) { var f = it.getAsFile(); if (f) out.push(f); }
      }
    }
    return out;
  }
  document.addEventListener("paste", function (e) {
    if (!session || $("chat").classList.contains("hidden") || document.querySelector(".backdrop")) return;
    var dt = e.clipboardData || window.clipboardData;
    var imgs = imageFiles(dt);
    if (imgs.length) { e.preventDefault(); attach(imgs); return; }
    var t = e.target;
    if (t && (t.tagName === "TEXTAREA" || t.tagName === "INPUT")) return;
    var text = dt.getData("text");
    if (text) {
      e.preventDefault();
      if (selected) setSelecting(false); // bring the composer back
      input.focus();
      input.setRangeText(text, input.selectionStart, input.selectionEnd, "end");
      autoGrow();
    }
  });

  var dragDepth = 0;
  function hasFiles(e) { return e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], "Files") !== -1; }
  document.addEventListener("dragenter", function (e) {
    if (!session || !settings.photos || !hasFiles(e)) return;
    dragDepth++; $("dropzone").classList.remove("hidden");
  });
  document.addEventListener("dragleave", function (e) { if (hasFiles(e) && --dragDepth <= 0) { dragDepth = 0; $("dropzone").classList.add("hidden"); } });
  document.addEventListener("dragover", function (e) { if (session && hasFiles(e)) e.preventDefault(); });
  document.addEventListener("drop", function (e) {
    dragDepth = 0; $("dropzone").classList.add("hidden");
    if (!session || !hasFiles(e)) return;
    e.preventDefault(); attach(e.dataTransfer.files);
  });

  // =====================================================================
  // Overlays: modal, sheet, lightbox
  // =====================================================================
  var layer = $("layer");
  function overlay(content, opts) {
    opts = opts || {};
    var bd = h("div", { class: "backdrop" + (opts.sheet ? " sheet-backdrop" : "") }, [content]);
    bd.addEventListener("mousedown", function (e) { if (e.target === bd && !opts.locked) close(); });
    function close() { if (!bd.parentNode) return; bd.remove(); if (opts.onClose) opts.onClose(); }
    bd._close = close;
    layer.append(bd);
    hydrateIcons(bd);
    var f = bd.querySelector("[autofocus]");
    if (f && !isTouch) setTimeout(function () { f.focus(); if (f.select) f.select(); }, 30);
    return close;
  }
  function closeTop() {
    if (!$("lightbox").classList.contains("hidden")) { closeLightbox(); return true; }
    var all = layer.querySelectorAll(".backdrop"), top = all[all.length - 1];
    if (top && !top._locked) { top._close(); return true; }
    return false;
  }
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") return;
    if (closeTop()) e.preventDefault();
    else if (selected) { setSelecting(false); e.preventDefault(); }
  });

  function modalShell(title, body, closable) {
    return h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title }, [
      h("div", { class: "modal-head" }, [
        h("h2", { text: title }),
        closable === false ? null : h("button", { class: "icon-btn", type: "button", "aria-label": "Close", "data-icon": "x", onclick: function () { closeTop(); } })
      ]),
      h("div", { class: "modal-body" }, [body])
    ]);
  }

  // ---------- Delete a message ----------
  function confirmDelete(items) {
    var c = items[0], n = items.length, image = c.kind === "image", text = image ? c.name : c.text.trim();
    var title = n > 1 ? "Delete " + n + " messages?" : image ? "Delete this photo?" : "Delete this message?";
    var note = n > 1 ? "They're removed from this device only. Everyone else keeps their copies."
      : "It's removed from this device only. Everyone else keeps their copy.";
    function remove() {
      close();
      removeClips(items.map(function (x) { return x.id; }));
      if (selected) setSelecting(false);
      toast(n > 1 ? n + " messages deleted from this device only" : "Deleted from this device only");
    }
    var close = overlay(modalShell(title, h("div", { class: "stack" }, [
      n > 1 ? null : h("div", { class: "del-preview", text: text.slice(0, 140) + (text.length > 140 ? "…" : "") }),
      h("div", { class: "caption", text: note }),
      h("div", { class: "prompt-actions" }, [
        h("button", { class: "btn", type: "button", text: "Cancel", autofocus: "true", onclick: function () { close(); } }),
        h("button", { class: "btn danger", type: "button", text: "Delete", onclick: remove })
      ])
    ])));
  }

  // ---------- Name ----------
  function sameName(a, b) { return String(a).trim().toLowerCase() === String(b).trim().toLowerCase(); }
  // Is this name used by someone else (another device) in the current room?
  function nameInUse(n) {
    return Object.keys(peers).some(function (id) { var p = peers[id]; return p.ready && p.dev !== deviceId && sameName(p.name, n); });
  }
  function freeName(base) {
    base = String(base).replace(/\s+\d+$/, "").slice(0, 26) || "User";
    for (var k = 2; k < 100; k++) if (!nameInUse(base + " " + k)) return base + " " + k;
    return randomUserName();
  }
  var takenOpen = false;
  function promptNameTaken() {
    if (takenOpen) return;
    takenOpen = true;
    askName(false, { taken: getName() }).then(function () { takenOpen = false; });
  }

  function askName(first, opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      var suggestion = opts.taken ? freeName(opts.taken) : nameConfirmed() ? getName() : randomUserName();
      var inp = h("input", { class: "input", maxlength: "30", placeholder: suggestion, "aria-label": "Your name", autofocus: true, autocomplete: "nickname" });
      if (opts.taken) inp.value = suggestion;
      else if (nameConfirmed()) inp.value = getName();
      var err = h("div", { class: "caption", style: "color:var(--danger);margin-top:6px", role: "alert" });
      var close, locked = first || !!opts.taken;
      function done() {
        var want = (inp.value || inp.placeholder).trim().slice(0, 30);
        if (nameInUse(want)) {
          err.textContent = "Someone in this room is already called " + want + ". Pick another name.";
          inp.focus(); inp.select();
          return;
        }
        var n = setName(want);
        $("nameDisplay") && ($("nameDisplay").textContent = n);
        send({ t: "name", name: n });
        renderLobbyMe(); renderPresence(); render();
        close(); resolve(n);
      }
      var body = h("form", { class: "stack", onsubmit: function (e) { e.preventDefault(); done(); } }, [
        h("div", { class: "caption", text: opts.taken ? "Someone in this room is already called " + opts.taken + ". Names are unique within a room, so choose a different one to keep chatting."
          : first ? "This is how you'll appear to others in the room. You can change it later in settings." : "Shown to everyone in the rooms you join. It must be different from everyone else's in the room." }),
        h("div", {}, [
          h("label", { class: "label", text: "Display name" }),
          h("div", { class: "field-row" }, [
            inp,
            h("button", { class: "btn", type: "button", title: "Random name", "aria-label": "Random name", "data-icon": "dice", onclick: function () { inp.value = randomUserName(); err.textContent = ""; inp.focus(); } })
          ]),
          err
        ]),
        h("div", { style: "display:flex;gap:8px;justify-content:flex-end" }, [
          first ? h("button", { class: "btn ghost", type: "button", text: "Use random name", onclick: function () { inp.value = inp.placeholder; done(); } }) : null,
          h("button", { class: "btn primary", type: "submit", text: first ? "Continue" : "Save" })
        ])
      ]);
      close = overlay(modalShell(opts.taken ? "That name is taken" : first ? "What should we call you?" : "Your name", body, !locked), { locked: locked });
      if (locked) layer.lastChild._locked = true;
    });
  }

  // ---------- Invite ----------
  function roomLink() { return location.origin + location.pathname + "#" + encodeURIComponent(session.secret); }
  function copyField(value, label) {
    var btn = h("button", { class: "btn", type: "button", "data-i": "copy", html: icon("copy"), "aria-label": "Copy " + label, title: "Copy " + label });
    btn.onclick = function () { copyText(value).then(function (ok) { if (ok) { flashIcon(btn); toast(cap(label) + " copied"); } }); };
    return h("div", {}, [
      h("label", { class: "label", text: cap(label) }),
      h("div", { class: "field-row" }, [h("input", { class: "input mono", readonly: true, value: value, onfocus: function () { this.select(); } }), btn])
    ]);
  }
  function openInvite() {
    if (!session) return;
    var link = roomLink(), qr = "";
    try { qr = QR.svg(link); } catch (e) { qr = ""; }
    var canShare = !!navigator.share;
    var body = h("div", { class: "stack" }, [
      h("div", { class: "caption", style: "text-align:center;margin-top:-4px", text: "Scan with your phone's camera to join this room." }),
      qr ? h("div", { class: "qr", html: qr }) : null,
      copyField(session.secret, "room code"),
      copyField(link, "link"),
      canShare ? h("button", { class: "btn primary lg block", type: "button", html: icon("share") + "Share invite…", onclick: function () {
        navigator.share({ title: "Join my P2P Board room", text: "Room code: " + session.secret, url: link }).catch(function () {});
      } }) : null,
      h("div", { class: "warn-note" }, [h("span", { html: icon("info") }), h("span", { class: "caption", text: "Anyone with this code or link can read and send messages in the room. Only share it with people and devices you trust." })])
    ]);
    overlay(modalShell("Invite to room", body));
  }

  // ---------- Members ----------
  function openMembers() {
    var box = h("div", { class: "members" });
    function fill() {
      box.innerHTML = "";
      box.append(h("div", { class: "member" }, [avatar(getName()), h("span", { class: "nm", text: getName() }), h("span", { class: "tag", text: "You" })]));
      Object.keys(peers).forEach(function (id) {
        var p = peers[id];
        if (!p.ready) return;
        box.append(h("div", { class: "member" }, [avatar(p.name), h("span", { class: "nm", text: p.name }), h("span", { class: "dot on" })]));
      });
      var waiting = Object.keys(peers).filter(function (id) { return !peers[id].ready; }).length;
      if (waiting) box.append(h("div", { class: "caption", style: "padding:6px 4px", text: waiting + " connection" + (waiting === 1 ? "" : "s") + " without the room key (not introduced yet)" }));
    }
    fill();
    openMembers.refresh = fill;
    overlay(modalShell("In this room", h("div", { class: "stack" }, [box, h("button", { class: "btn block", type: "button", html: icon("userPlus") + "Invite someone", onclick: function () { closeTop(); openInvite(); } })])), { onClose: function () { openMembers.refresh = null; } });
  }

  // ---------- Settings ----------
  function toggle(key, onChange) {
    var inp = h("input", { type: "checkbox", role: "switch" });
    inp.checked = !!settings[key];
    inp.onchange = function () { settings[key] = inp.checked; saveSettings(); if (onChange) onChange(inp.checked, inp); };
    return h("label", { class: "switch" }, [inp, h("span")]);
  }
  function segmented(key, options, onChange) {
    var wrap = h("div", { class: "seg", role: "radiogroup" });
    options.forEach(function (o) {
      var b = h("button", { type: "button", role: "radio", "aria-checked": String(settings[key] === o[0]), class: settings[key] === o[0] ? "on" : "", html: (o[2] ? icon(o[2]) : "") + escapeHtml(o[1]) });
      b.onclick = function () {
        settings[key] = o[0]; saveSettings();
        wrap.querySelectorAll("button").forEach(function (x) { x.classList.remove("on"); x.setAttribute("aria-checked", "false"); });
        b.classList.add("on"); b.setAttribute("aria-checked", "true");
        if (onChange) onChange(o[0]);
      };
      wrap.append(b);
    });
    return wrap;
  }
  function setting(title, desc, control) {
    return h("div", { class: "setting" }, [h("div", { class: "txt" }, [h("b", { text: title }), desc ? h("span", { text: desc }) : null]), control]);
  }
  function settingCol(title, desc, control) {
    return h("div", { class: "setting col" }, [h("div", { class: "txt" }, [h("b", { text: title }), desc ? h("span", { text: desc }) : null]), control]);
  }

  function openSettings() {
    var inRoom = !!session && !$("chat").classList.contains("hidden");
    var nameBtn = h("button", { class: "btn", type: "button", html: '<span id="nameDisplay"></span>', onclick: function () { askName(false); } });
    nameBtn.querySelector("span").textContent = getName();
    var sections = [
      h("div", { class: "section" }, [
        h("span", { class: "eyebrow", text: "Profile" }),
        setting("Display name", "Shown to others in the room", nameBtn)
      ]),
      h("div", { class: "section" }, [
        h("span", { class: "eyebrow", text: "Appearance" }),
        settingCol("Theme", null, segmented("theme", [["system", "System", "monitor"], ["light", "Light", "sun"], ["dark", "Dark", "moon"]], applyTheme))
      ]),
      h("div", { class: "section" }, [
        h("span", { class: "eyebrow", text: "Messages" }),
        setting("Render Markdown", "Formatting, links and highlighted code blocks", toggle("markdown", function () { mdCache = {}; render(); updateHints(); })),
        setting("Enter sends", "Otherwise use Ctrl+Enter. Shift+Enter always adds a line", toggle("enterSends", updateHints)),
        setting("Notifications", "Alert me about new messages while this tab is in the background", toggle("notify", function (on, inp) {
          if (on && "Notification" in window && Notification.permission !== "granted") {
            Notification.requestPermission().then(function (p) { if (p !== "granted") { settings.notify = false; saveSettings(); inp.checked = false; toast("Notifications were blocked by the browser"); } });
          }
        }))
      ]),
      h("div", { class: "section" }, [
        h("span", { class: "eyebrow", text: "Photos" }),
        setting("Send and receive photos", "Turn off for a text-only clipboard. Incoming photos are blocked", toggle("photos", function () { updateHints(); render(); }))
      ]),
      h("div", { class: "section" }, [
        h("span", { class: "eyebrow", text: "When someone joins" }),
        settingCol("Share earlier messages", "Send them this device's recent history (up to " + HISTORY_LIMIT + " messages)",
          segmented("history", [["ask", "Ask me"], ["always", "Always"], ["never", "Never"]])),
        setting("Include photos in history", "Photos can make history large", toggle("historyPhotos"))
      ])
    ];
    if (inRoom) {
      var roomSec = h("div", { class: "section" }, [
        h("span", { class: "eyebrow", text: "This room" }),
        setting("Clear chat", "Removes every message from this device only. Sent messages stay with everyone else", h("button", { class: "btn danger", type: "button", text: "Clear", onclick: function () {
          if (confirm("Remove all messages in this room from this device? Everyone else keeps their copies.")) { clearClips(); toast("Cleared on this device"); }
        } })),
        LEGACY_RE.test(session.secret) && !localStorage.getItem("legacy-checked:" + session.secret)
          ? setting("Import from old version", "Fetches messages the first version stored on the server. Sends the room code to the server once",
              h("button", { class: "btn", type: "button", text: "Import", onclick: function () { closeTop(); importFromOldServer(); } }))
          : null,
        h("div", { style: "margin-top:8px" }, [h("button", { class: "btn block", type: "button", html: icon("logout") + "Leave room", onclick: function () { closeTop(); location.hash = ""; } })])
      ]);
      sections.push(roomSec);
    }
    var sheet = h("div", { class: "sheet", role: "dialog", "aria-label": "Settings" }, [
      h("div", { class: "sheet-head" }, [h("h2", { text: "Settings" }), h("button", { class: "icon-btn", type: "button", "aria-label": "Close", "data-icon": "x", onclick: function () { closeTop(); } })]),
      h("div", {}, sections),
      h("div", { class: "section caption", style: "margin-top:auto", html: icon("lock") + " Messages are encrypted with AES-256 in your browser. The server only relays unreadable data and never stores messages. " + EXPIRE_NOTE })
    ]);
    overlay(sheet, { sheet: true });
  }

  // ---------- Lightbox ----------
  var lbClip = null;
  function openLightbox(c) {
    lbClip = c;
    $("lbImg").src = urlFor(c);
    $("lbCaption").textContent = c.from + " · " + fmtFull(c.ts) + (c.w ? " · " + c.w + "×" + c.h : "") + " · " + fmtSize(c.blob.size);
    $("lightbox").classList.remove("hidden");
  }
  function closeLightbox() { $("lightbox").classList.add("hidden"); $("lbImg").removeAttribute("src"); lbClip = null; }
  $("lbClose").onclick = closeLightbox;
  $("lightbox").addEventListener("click", function (e) { if (e.target.classList.contains("lb-img")) closeLightbox(); });
  $("lbSave").onclick = function () { if (lbClip) saveImage(lbClip); };
  $("lbCopy").onclick = function () {
    var b = this;
    b.setAttribute("data-i", "copy");
    if (lbClip) copyImage(lbClip).then(function (ok) { if (ok) flashIcon(b); else toast("This browser can't copy images. Use Save instead"); });
  };

  // =====================================================================
  // Lobby
  // =====================================================================
  function renderLobbyMe() {
    var b = $("lobbyMe");
    b.innerHTML = "";
    b.append(avatar(getName()));
    b.append(document.createTextNode(getName()));
    b.querySelector(".avatar").style.cssText += ";width:24px;height:24px;font-size:10px";
  }
  function renderRecent() {
    var items = recentRooms(), box = $("recentList");
    $("recentBox").classList.toggle("hidden", !items.length);
    box.innerHTML = "";
    items.forEach(function (r) {
      box.append(h("div", { class: "recent-item", role: "button", tabindex: "0", onclick: function () { location.hash = encodeURIComponent(r.code); },
        onkeydown: function (e) { if (e.key === "Enter") location.hash = encodeURIComponent(r.code); } }, [
        h("span", { html: icon("lock"), style: "color:var(--ink4);display:flex" }),
        h("span", { class: "code mono", text: r.code }),
        h("span", { class: "when", text: timeAgo(r.ts) }),
        h("button", { class: "icon-btn sm", type: "button", "aria-label": "Forget room", title: "Forget", html: icon("x"), onclick: function (e) { e.stopPropagation(); forgetRecent(r.code); renderRecent(); } })
      ]));
    });
  }
  function normalizeCode(raw) {
    raw = String(raw || "").trim();
    var hashAt = raw.indexOf("#");
    if (/^https?:\/\//i.test(raw) && hashAt >= 0) { try { raw = decodeURIComponent(raw.slice(hashAt + 1)); } catch (e) {} }
    if (/^[A-Za-z0-9]+([ -]+[A-Za-z0-9]+)+$/.test(raw)) raw = raw.toLowerCase().replace(/[ -]+/g, "-");
    return raw.slice(0, 100);
  }
  $("createBtn").onclick = function () { location.hash = randomRoomCode(); };
  $("joinForm").onsubmit = function (e) {
    e.preventDefault();
    var code = normalizeCode($("joinInput").value);
    if (!code) { toast("Enter a room code"); $("joinInput").focus(); return; }
    location.hash = encodeURIComponent(code);
  };
  $("lobbyMe").onclick = function () { askName(false); };
  $("lobbySettings").onclick = openSettings;

  // =====================================================================
  // Routing
  // =====================================================================
  function updateTitle() {
    var base = session ? session.secret + " · P2P Board" : "P2P Board";
    document.title = (unread ? "(" + unread + ") " : "") + base;
  }
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) { unread = 0; updateTitle(); if (session && (!ws || ws.readyState > 1)) connect(); }
  });

  async function route() {
    disconnect();
    token++;
    var t = token;
    session = null;
    asked = {}; events = []; clips = []; mdCache = {};
    Object.keys(urls).forEach(forget);
    pending.forEach(function (p) { URL.revokeObjectURL(p.url); });
    pending = [];
    connectedOnce = false;
    var secret = "";
    try { secret = decodeURIComponent(location.hash.slice(1)).trim(); } catch (e) {}

    if (!secret) {
      $("chat").classList.add("hidden");
      $("lobby").classList.remove("hidden");
      renderLobbyMe(); renderRecent(); updateTitle(); sweepExpired();
      if (!isTouch) $("joinInput").focus();
      return;
    }
    $("lobby").classList.add("hidden");
    $("chat").classList.remove("hidden");
    $("roomCode").textContent = secret;
    list.innerHTML = "";
    setSelecting(false);
    renderTray(); updateHints(); renderPresence();

    if (!window.isSecureContext || !crypto.subtle) {
      $("insecure").classList.remove("hidden");
      $("presenceText").textContent = "Encryption unavailable on this address";
      return;
    }
    if (!nameConfirmed()) { await askName(true); if (t !== token) return; }

    var s = await deriveRoom(secret);
    var stored = await dbLoad(s.id);
    if (t !== token) return;
    session = s;
    clips = stored.sort(function (a, b) { return a.ts - b.ts; });
    touchRecent(secret);
    updateTitle();
    render({ scroll: true });
    renderPresence();
    connect();
    migrateOld(s);
    if (!isTouch) input.focus();
  }

  $("backBtn").onclick = function () { location.hash = ""; };
  $("inviteBtn").onclick = openInvite;
  $("settingsBtn").onclick = openSettings;
  $("membersBtn").onclick = openMembers;
  $("presenceBtn").onclick = openMembers;
  window.addEventListener("hashchange", route);

  hydrateIcons();
  route();
  sweepExpired();
  setInterval(sweepExpired, 10 * 60 * 1000);

  window.__clip = { MD: MD, HL: HL, QR: QR }; // for debugging in the console
})();
</script>
</body>
</html>
`;
