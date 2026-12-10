// XSILENT Key Panel — Cloudflare Worker backend (100% free tier)
// Loader endpoint: POST /server  (form: game, user_key, serial, nonce, ts, epk)
// Admin system:    login + referral-only registration (pehla account = owner)
// Admin API:       /api/auth, /api/register, /api/keys, /api/referrals (owner), /api/admins (owner)
import { md5 } from "./md5.js";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Loader-Key",
};
const LIFETIME_TS = 4102444799; // 2099-12-31 23:59:59 UTC

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...CORS },
  });
}
const nowSec = () => Math.floor(Date.now() / 1000);
function fmtEXP(ts) {
  return new Date(ts * 1000).toISOString().slice(0, 19).replace("T", " ");
}
function b64url(bytes) {
  let s = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
function b64urlDecode(str) {
  str = String(str).replaceAll("-", "+").replaceAll("_", "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}
function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// ---------- Password hashing (PBKDF2-SHA256) ----------
async function hashPassword(password, saltBytes) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltBytes, iterations: 100000, hash: "SHA-256" }, key, 256);
  return new Uint8Array(bits);
}
async function newSaltedHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt);
  return { salt: b64url(salt), hash: b64url(hash) };
}
async function checkPassword(password, saltB64, hashB64) {
  const hash = await hashPassword(String(password), b64urlDecode(saltB64));
  return bytesEqual(hash, b64urlDecode(hashB64));
}

// ---------- Session token (HMAC) ----------
async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function makeToken(env, admin, ttlSec = 12 * 3600) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ aid: admin.id, username: admin.username, role: admin.role, exp: nowSec() + ttlSec })));
  const key = await hmacKey(env.SECRET_SUFFIX || "dev-secret");
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return payload + "." + b64url(sig);
}
async function verifyToken(env, token) {
  try {
    const [payload, sig] = String(token || "").split(".");
    if (!payload || !sig) return null;
    const key = await hmacKey(env.SECRET_SUFFIX || "dev-secret");
    const ok = await crypto.subtle.verify("HMAC", key, b64urlDecode(sig), new TextEncoder().encode(payload));
    if (!ok) return null;
    const data = JSON.parse(new TextDecoder().decode(b64urlDecode(payload)));
    if (!data.exp || data.exp <= nowSec()) return null;
    return data;
  } catch { return null; }
}
async function requireAuth(req, env) {
  const h = req.headers.get("Authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  const claims = await verifyToken(env, token);
  if (!claims || !env.DB) return null;
  const admin = await env.DB.prepare("SELECT id, username, role, status FROM admins WHERE id = ?").bind(claims.aid).first();
  if (!admin || admin.status !== "active") return null;
  return admin;
}
const ownerOnly = (admin) => admin && admin.role === "owner";

function genKey() {
  const cs = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  let s = "";
  for (let i = 0; i < 16; i++) {
    if (i && i % 4 === 0) s += "-";
    s += cs[buf[i] % cs.length];
  }
  return s;
}
function genReferral() {
  const cs = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  let s = "REF";
  for (let i = 0; i < 12; i++) {
    if (i && i % 4 === 0) s += "-";
    s += cs[buf[i] % cs.length];
  }
  return s;
}
async function listKeys(env) {
  const { results } = await env.DB.prepare(
    `SELECT k.*, a.username AS created_by_name, GROUP_CONCAT(d.serial) AS devices
     FROM keys k
     LEFT JOIN admins a ON a.id = k.created_by
     LEFT JOIN key_devices d ON d.key_id = k.id
     GROUP BY k.id ORDER BY k.id DESC`
  ).all();
  // Har device ka pura info (serial + pehli login + last login) panel ko bhejna hai
  const devRes = await env.DB.prepare(
    "SELECT key_id, serial, first_seen, last_seen FROM key_devices ORDER BY first_seen ASC"
  ).all();
  const byKey = new Map();
  for (const d of (devRes.results || [])) {
    if (!byKey.has(d.key_id)) byKey.set(d.key_id, []);
    byKey.get(d.key_id).push({ serial: d.serial, first_seen: d.first_seen, last_seen: d.last_seen });
  }
  return (results || []).map((r) => ({
    ...r,
    devices: r.devices ? String(r.devices).split(",") : [],
    devices_detail: byKey.get(r.id) || [],
    status_display: r.status !== "active" ? "blocked" : (r.expiry_ts <= nowSec() ? "expired" : "active"),
  }));
}
async function dbReady(env) {
  try {
    await env.DB.prepare("SELECT COUNT(*) AS c FROM admins").first();
    return true;
  } catch { return false; }
}
const MIGRATE_HINT = "Auth tables nahi mile. Pehle migration apply karo: wrangler d1 migrations apply xsilent-keys --remote";


// ---- fraction loader protocol: outer {"fckyou": base64(XOR(innerJSON, "Anil"))} ----
function fckyouEnc(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  const key = [65, 110, 105, 108]; // "Anil"
  const x = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) x[i] = bytes[i] ^ key[i % 4];
  let bin = "";
  for (let i = 0; i < x.length; i += 8192) bin += String.fromCharCode.apply(null, x.subarray(i, i + 8192));
  return btoa(bin);
}
function failResp(reason) {
  const n = nowSec();
  const data = { token: "", rng: n, EXP: "", exp: 0, expiry: 0, time: n, timestamp: n, ts: n };
  const inner = { status: false, reason, token: "", rng: n, EXP: "", exp: 0, expiry: 0, time: n, timestamp: n, ts: n, code: 0, data };
  return json({ status: false, token: "", rng: n, EXP: "", exp: 0, expiry: 0, time: n, timestamp: n, ts: n, code: 0, reason, fckyou: fckyouEnc(inner), data });
}

// ---------------- Loader verify (unchanged format) ----------------
async function handleVerify(req, env) {
  let user_key = "", serial = "";
  const ct = req.headers.get("Content-Type") || "";
  if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
    const form = await req.formData();
    user_key = String(form.get("user_key") || "").trim();
    serial = String(form.get("serial") || "").trim();
  } else {
    try {
      const body = await req.json();
      user_key = String(body.user_key || body.key || "").trim();
      serial = String(body.serial || body.hwid || "").trim();
    } catch { /* ignore */ }
  }
  if (env.LOADER_KEY && req.headers.get("X-Loader-Key") && req.headers.get("X-Loader-Key") !== env.LOADER_KEY) {
    return failResp("Forbidden");
  }
  if (!user_key || !serial) return failResp("Bad Parameter");
  if (!env.DB) return failResp("Server DB not configured");
  if (!env.SECRET_SUFFIX) return failResp("Server secret not configured");

  const row = await env.DB.prepare("SELECT * FROM keys WHERE license_key = ?").bind(user_key).first();
  if (!row) return failResp("Invalid key");
  if (row.status !== "active") return failResp("Key blocked");
  const now = nowSec();
  if (row.expiry_ts <= now) return failResp("Key expired on " + fmtEXP(row.expiry_ts));

  const devs = await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials = (devs.results || []).map((d) => d.serial);
  if (!serials.includes(serial)) {
    if (serials.length >= row.max_devices) return failResp("Max devices reached");
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen) VALUES (?, ?, ?, ?)").bind(row.id, serial, now, now).run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ? WHERE key_id = ? AND serial = ?").bind(now, row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();

  const _fracSuffix = "Vm8Lk7Uj546tergch5tdgtrhwrer54E";
  const _suffix = req.headers.get("X-Loader-Key") ? env.SECRET_SUFFIX : _fracSuffix;
  const token = md5(`PUBG-${user_key}-${serial}-${_suffix}`);
  const EXP = fmtEXP(row.expiry_ts);
  const dataOk = { token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now };
  const innerOk = { status: true, token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now, code: 200, reason: "", data: dataOk };
  return json({ status: true, token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now, code: 200, reason: "", fckyou: fckyouEnc(innerOk), data: dataOk });
}

// ---------------- Auth: login / register ----------------
async function handleAuth(req, env) {
  if (!env.DB) return json({ ok: false, error: "DB binding nahi mila" }, 500);
  if (!env.SECRET_SUFFIX) return json({ ok: false, error: "SECRET_SUFFIX secret set nahi hai." }, 500);
  if (!(await dbReady(env))) return json({ ok: false, error: MIGRATE_HINT }, 500);
  const body = await req.json().catch(() => ({}));
  const username = String(body.username || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!username || !password) return json({ ok: false, error: "Username aur password dono required" }, 400);
  const admin = await env.DB.prepare("SELECT * FROM admins WHERE username = ?").bind(username).first();
  if (!admin) return json({ ok: false, error: "Account nahi mila. Pehle register karo (referral code owner se milega)." }, 404);
  if (admin.status !== "active") return json({ ok: false, error: "Ye account blocked hai. Owner se contact karo." }, 403);
  const okPw = await checkPassword(password, admin.salt, admin.password_hash);
  if (!okPw) return json({ ok: false, error: "Galat password" }, 401);
  await env.DB.prepare("UPDATE admins SET last_login_at = ? WHERE id = ?").bind(nowSec(), admin.id).run();
  const token = await makeToken(env, admin);
  return json({ ok: true, token, user: { id: admin.id, username: admin.username, role: admin.role } });
}

async function handleRegister(req, env) {
  if (!env.DB) return json({ ok: false, error: "DB binding nahi mila" }, 500);
  if (!env.SECRET_SUFFIX) return json({ ok: false, error: "SECRET_SUFFIX secret set nahi hai." }, 500);
  if (!(await dbReady(env))) return json({ ok: false, error: MIGRATE_HINT }, 500);
  const body = await req.json().catch(() => ({}));
  const username = String(body.username || "").trim().toLowerCase();
  const password = String(body.password || "");
  const referral = String(body.referral_code || "").trim().toUpperCase();
  if (!/^[a-z0-9_]{3,32}$/.test(username)) return json({ ok: false, error: "Username 3-32 character ka rakho (sirf letters, numbers, _)" }, 400);
  if (password.length < 8) return json({ ok: false, error: "Password kam se kam 8 character ka rakho" }, 400);

  const countRow = await env.DB.prepare("SELECT COUNT(*) AS c FROM admins").first();
  const isBootstrapOwner = !countRow || countRow.c === 0;

  let refRow = null;
  if (!isBootstrapOwner) {
    if (!referral) return json({ ok: false, error: "Registration ke liye referral code zaroori hai. Referral sirf panel owner deta hai." }, 400);
    refRow = await env.DB.prepare("SELECT * FROM referrals WHERE code = ?").bind(referral).first();
    if (!refRow) return json({ ok: false, error: "Galat referral code" }, 400);
    if (refRow.status !== "unused") return json({ ok: false, error: "Ye referral code pehle use ho chuka hai ya band hai" }, 400);
  }

  const exist = await env.DB.prepare("SELECT id FROM admins WHERE username = ?").bind(username).first();
  if (exist) return json({ ok: false, error: "Ye username pehle se exist karta hai" }, 400);

  const { salt, hash } = await newSaltedHash(password);
  const role = isBootstrapOwner ? "owner" : "admin";
  const now = nowSec();
  const ins = await env.DB.prepare(
    "INSERT INTO admins (username, password_hash, salt, role, status, created_at, referral_code) VALUES (?, ?, ?, ?, 'active', ?, ?)"
  ).bind(username, hash, salt, role, now, isBootstrapOwner ? null : referral).run();
  const newId = ins.meta.last_row_id;

  if (!isBootstrapOwner && refRow) {
    await env.DB.prepare("UPDATE referrals SET status='used', used_by=?, used_at=? WHERE id=? AND status='unused'")
      .bind(newId, now, refRow.id).run();
  }
  return json({ ok: true, user: { id: newId, username, role }, bootstrap_owner: isBootstrapOwner });
}

// ---------------- Admin API ----------------
async function handleAdmin(req, env, url) {
  const path = url.pathname;
  if (path === "/api/auth") return handleAuth(req, env);
  if (path === "/api/register") return handleRegister(req, env);
  if (!env.DB) return json({ ok: false, error: "DB binding nahi mila" }, 500);
  if (!(await dbReady(env))) return json({ ok: false, error: MIGRATE_HINT }, 500);
  const admin = await requireAuth(req, env);
  if (!admin) return json({ ok: false, error: "Unauthorized - pehle login karo" }, 401);

  if (path === "/api/me" && req.method === "GET") {
    return json({ ok: true, user: { id: admin.id, username: admin.username, role: admin.role } });
  }

  if (path === "/api/change-password" && req.method === "POST") {
    const body = await req.json().catch(() => ({}));
    const oldPw = String(body.oldPassword || ""), newPw = String(body.newPassword || "");
    if (newPw.length < 8) return json({ ok: false, error: "Naya password kam se kam 8 character ka rakho" }, 400);
    const full = await env.DB.prepare("SELECT * FROM admins WHERE id = ?").bind(admin.id).first();
    if (!(await checkPassword(oldPw, full.salt, full.password_hash))) return json({ ok: false, error: "Purana password galat hai" }, 401);
    const { salt, hash } = await newSaltedHash(newPw);
    await env.DB.prepare("UPDATE admins SET password_hash=?, salt=? WHERE id=?").bind(hash, salt, admin.id).run();
    return json({ ok: true });
  }

  // ----- Owner-only: referrals -----
  if (path.startsWith("/api/referrals")) {
    if (!ownerOnly(admin)) return json({ ok: false, error: "Sirf owner hi referral codes bana sakta hai" }, 403);
    if (path === "/api/referrals" && req.method === "GET") {
      const { results } = await env.DB.prepare(
        `SELECT r.*, a.username AS created_by_name, u.username AS used_by_name
         FROM referrals r
         LEFT JOIN admins a ON a.id = r.created_by
         LEFT JOIN admins u ON u.id = r.used_by
         ORDER BY r.id DESC`
      ).all();
      return json({ ok: true, referrals: results || [] });
    }
    if (path === "/api/referrals" && req.method === "POST") {
      const body = await req.json().catch(() => ({}));
      const note = String(body.note || "").slice(0, 120);
      const code = genReferral();
      await env.DB.prepare("INSERT INTO referrals (code, note, created_by, status, created_at) VALUES (?, ?, ?, 'unused', ?)")
        .bind(code, note, admin.id, nowSec()).run();
      return json({ ok: true, code });
    }
    const rm = path.match(/^\/api\/referrals\/(\d+)\/revoke$/);
    if (rm && req.method === "POST") {
      const id = Number(rm[1]);
      await env.DB.prepare("UPDATE referrals SET status='revoked' WHERE id=? AND status='unused'").bind(id).run();
      return json({ ok: true });
    }
    return json({ ok: false, error: "Not found: " + path }, 404);
  }

  // ----- Owner-only: admin accounts -----
  if (path.startsWith("/api/admins")) {
    if (!ownerOnly(admin)) return json({ ok: false, error: "Sirf owner hi admin accounts manage kar sakta hai" }, 403);
    if (path === "/api/admins" && req.method === "GET") {
      const { results } = await env.DB.prepare(
        "SELECT id, username, role, status, referral_code, created_at, last_login_at FROM admins ORDER BY id"
      ).all();
      return json({ ok: true, admins: results || [] });
    }
    const am = path.match(/^\/api\/admins\/(\d+)\/(block|unblock)$/);
    if (am && req.method === "POST") {
      const id = Number(am[1]);
      if (id === admin.id) return json({ ok: false, error: "Apne aap ko block nahi kar sakte" }, 400);
      const target = await env.DB.prepare("SELECT * FROM admins WHERE id=?").bind(id).first();
      if (!target) return json({ ok: false, error: "Account nahi mila" }, 404);
      if (target.role === "owner") return json({ ok: false, error: "Owner account block nahi ho sakta" }, 400);
      const st = am[2] === "block" ? "blocked" : "active";
      await env.DB.prepare("UPDATE admins SET status=? WHERE id=?").bind(st, id).run();
      return json({ ok: true });
    }
    const dmAdm = path.match(/^\/api\/admins\/(\d+)$/);
    if (dmAdm && req.method === "DELETE") {
      const id = Number(dmAdm[1]);
      if (id === admin.id) return json({ ok: false, error: "Apne aap ko delete nahi kar sakte" }, 400);
      const target = await env.DB.prepare("SELECT * FROM admins WHERE id=?").bind(id).first();
      if (!target) return json({ ok: false, error: "Account nahi mila" }, 404);
      if (target.role === "owner") return json({ ok: false, error: "Owner account delete nahi ho sakta" }, 400);
      await env.DB.prepare("DELETE FROM admins WHERE id=?").bind(id).run();
      return json({ ok: true });
    }
    return json({ ok: false, error: "Not found: " + path }, 404);
  }

  // ----- Keys (sab logged-in admins ke liye) -----
  if (path === "/api/stats" && req.method === "GET") {
    const keys = await listKeys(env);
    const now = nowSec();
    return json({
      ok: true,
      total: keys.length,
      active: keys.filter((k) => k.status === "active" && k.expiry_ts > now).length,
      expired: keys.filter((k) => k.expiry_ts <= now).length,
      blocked: keys.filter((k) => k.status !== "active").length,
    });
  }

  if (path === "/api/keys" && req.method === "GET") {
    let keys = await listKeys(env);
    const q = (url.searchParams.get("search") || "").toLowerCase();
    const st = url.searchParams.get("status") || "";
    if (q) keys = keys.filter((k) => k.license_key.toLowerCase().includes(q) || (k.note || "").toLowerCase().includes(q));
    if (st) keys = keys.filter((k) => k.status_display === st);
    return json({ ok: true, keys });
  }

  if (path === "/api/keys" && req.method === "POST") {
    const body = await req.json().catch(() => ({}));
    const days = Number(body.days ?? 30);
    const maxDevices = Math.min(10, Math.max(1, parseInt(body.maxDevices || "1", 10) || 1));
    const note = String(body.note || "").slice(0, 120);
    let license_key = String(body.license_key || "").trim().toUpperCase();
    if (!license_key) license_key = genKey();
    if (!/^[A-Z0-9][A-Z0-9\-_]{2,63}$/.test(license_key)) return json({ ok: false, error: "Key sirf letters/numbers/-/_ me rakho (kam se kam 4 character)" }, 400);
    const exist = await env.DB.prepare("SELECT id FROM keys WHERE license_key = ?").bind(license_key).first();
    if (exist) return json({ ok: false, error: "Ye key pehle se exist karti hai" }, 400);
    const now = nowSec();
    const expiry_ts = days <= 0 ? LIFETIME_TS : now + days * 86400;
    const res = await env.DB.prepare(
      "INSERT INTO keys (license_key, note, status, max_devices, created_at, expiry_ts, created_by) VALUES (?, ?, 'active', ?, ?, ?, ?)"
    ).bind(license_key, note, maxDevices, now, expiry_ts, admin.id).run();
    return json({ ok: true, id: res.meta.last_row_id, license_key, expiry_ts, EXP: fmtEXP(expiry_ts) });
  }

  const m = path.match(/^\/api\/keys\/(\d+)\/(block|unblock|reset-device|renew|delete)$/);
  if (m && req.method === "POST") {
    const id = Number(m[1]), action = m[2];
    if (action === "block") await env.DB.prepare("UPDATE keys SET status='blocked' WHERE id=?").bind(id).run();
    if (action === "unblock") await env.DB.prepare("UPDATE keys SET status='active' WHERE id=?").bind(id).run();
    if (action === "delete") {
      await env.DB.prepare("DELETE FROM key_devices WHERE key_id=?").bind(id).run();
      await env.DB.prepare("DELETE FROM keys WHERE id=?").bind(id).run();
      return json({ ok: true });
    }
    if (action === "reset-device") await env.DB.prepare("DELETE FROM key_devices WHERE key_id=?").bind(id).run();
    if (action === "renew") {
      const body = await req.json().catch(() => ({}));
      const days = Number(body.days ?? 30);
      const row = await env.DB.prepare("SELECT expiry_ts FROM keys WHERE id=?").bind(id).first();
      if (!row) return json({ ok: false, error: "Key nahi mili" }, 404);
      const base = Math.max(nowSec(), row.expiry_ts);
      const expiry_ts = days <= 0 ? LIFETIME_TS : base + days * 86400;
      await env.DB.prepare("UPDATE keys SET expiry_ts=?, status='active' WHERE id=?").bind(expiry_ts, id).run();
      return json({ ok: true, expiry_ts, EXP: fmtEXP(expiry_ts) });
    }
    return json({ ok: true });
  }

  const dm = path.match(/^\/api\/keys\/(\d+)$/);
  if (dm && req.method === "DELETE") {
    const id = Number(dm[1]);
    await env.DB.prepare("DELETE FROM key_devices WHERE key_id=?").bind(id).run();
    await env.DB.prepare("DELETE FROM keys WHERE id=?").bind(id).run();
    return json({ ok: true });
  }
  return json({ ok: false, error: "Not found: " + path }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
    try {
      if (url.pathname === "/" || url.pathname === "/health") return json({ ok: true, service: "xsilent-key-panel", time: fmtEXP(nowSec()) });
      if (url.pathname === "/server" || url.pathname === "/api/verify") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleVerify(req, env);
      }
      if (url.pathname.startsWith("/api/")) return await handleAdmin(req, env, url);
      return json({ ok: false, error: "Not found" }, 404);
    } catch (e) {
      return json({ ok: false, error: String(e && e.message || e) }, 500);
    }
  },
};
