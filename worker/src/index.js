// XSILENT Key Panel — Cloudflare Worker backend (100% free tier)
// Loader endpoint: POST /server  (form: game, user_key, serial, nonce, ts, epk)
// Admin system:    login + referral-only registration (pehla account = owner)
// Admin API:       /api/auth, /api/register, /api/keys, /api/referrals (owner), /api/admins (owner)
import { md5 } from "./md5.js";

const LIB_GITHUB_RAW = "https://raw.githubusercontent.com/anuragmishra2922-dot/eriic-lib/main/libbgmi.zip";
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Loader-Key, X-Enc-Key",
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
  // Loaders parse EXP as device-local time (IST audience) — send IST wall-clock, not UTC,
  // otherwise loader timer hits 0 five-and-a-half hours early while panel still sees key valid.
  return new Date(ts * 1000 + 19800000).toISOString().slice(0, 19).replace("T", " ");
}
const cleanModel = (v) => String(v || "").trim().replace(/\s+/g, " ").slice(0, 80);
let _colsEnsured = false;
async function ensureDeviceCols(env) {
  if (_colsEnsured || !env.DB) return;
  try {
    const info = await env.DB.prepare("PRAGMA table_info(key_devices)").all();
    const cols = new Set((info.results || []).map((r) => r.name));
    if (!cols.has("model")) await env.DB.prepare("ALTER TABLE key_devices ADD COLUMN model TEXT").run();
    if (!cols.has("source")) await env.DB.prepare("ALTER TABLE key_devices ADD COLUMN source TEXT").run();
  } catch (e) { /* ignore — migration 0003 bhi chalega */ }
  _colsEnsured = true;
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
  await ensureDeviceCols(env);
  const { results } = await env.DB.prepare(
    `SELECT k.*, a.username AS created_by_name, GROUP_CONCAT(d.serial) AS devices
     FROM keys k
     LEFT JOIN admins a ON a.id = k.created_by
     LEFT JOIN key_devices d ON d.key_id = k.id
     GROUP BY k.id ORDER BY k.id DESC`
  ).all();
  // Har device ka pura info (serial + pehli login + last login) panel ko bhejna hai
  const devRes = await env.DB.prepare(
    "SELECT key_id, serial, first_seen, last_seen, model, source FROM key_devices ORDER BY first_seen ASC"
  ).all();
  const byKey = new Map();
  for (const d of (devRes.results || [])) {
    if (!byKey.has(d.key_id)) byKey.set(d.key_id, []);
    byKey.get(d.key_id).push({ serial: d.serial, first_seen: d.first_seen, last_seen: d.last_seen, model: d.model || "", source: d.source || "" });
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

// ---- BT-AIM (FractionLoader) encrypted protocol: POST /btconnect ----
// Request:  X-Enc-Key = b64(RSA-PKCS1v1.5("<sessionKey32>:<sessionIv16>")), body = b64(ct)+"."+b64(tag) [AES-256-GCM, key/iv = ASCII session strings]
// Plaintext: game=PUBGNR&user_key=<KEY>&serial=<SER> ; Response: same dot-format, JSON plaintext (status/data/token/rng/EXP/...)
// Token = md5("PUBGNR-<user_key>-<serial>-FractionLoader123") ; Secrets: BT_RSA_N/D/P/Q/DP/DQ/QINV (hex)
const BT_APP_SHA = "1E08A903AEF9C3A721510B64EC764D01D3D094EB954161B62544EA8F187B5953";
const BT_RSA_FALLBACK = { n:"b69634b27681152d4772430aebda85fccdfc254a5aa5a1ab24f97a029cce2d259e56ff29ee649ee3ee27ec46da763845966cabde059b058f156409575e1ea6751c611b7dcc89a4efd0803d8a5f4f7f0d3cd2166253b7a059b62202691c9e19481e22e2115d1148d2db9241d57c92072fada280741de8e8299b431e6d991c5aabbb3112ea5ea7c27274be18fd594df236fa74a5248e5387deb5188e04290e215ca008ea891a8ef0ae5746efd9d12d60090c60fb0debdaaad6875dd7df591155b073f5306fa615a6c93e5e6d8523e4af7cfb4302f12ec8200fb3bb9e7a50c3264600a1158567fb503003765dbcc15a12519ea1cccfc427a489d4d96be797d3ee17", d:"fc4d1304883c56c6fab329712df808ae0cf51f925f3000f63d617ef79d3649ac71e04537ebf39e9bd7bbd303155dc6e461b848c5c37933754459b78ec2c017c43c32f38a21d911d1508be47e10b6091a81b0ccbd92716b628c0af2c9cc81aaedbcb6f72c872e1b3343b616c2aa201f4e02e14a1f2a356c9a11b1ed9a04b8e98f8bb99de707ab573711f2449b4e2607e3c8dbda20ea4b45edd9497b25d8fa719383a232e243a469a91359b8f5ba473628454472d8cc4f6b7e0f5d605d802860e7c31aaff0007b6a776926b94040b18a1c4f75c83a9ea85c7b55b8563f90c8def9becd589b3f04ba8c1e00604af1dae6c82b92e340dc15b5519e37c3724e11e01", p:"ef7b9c3fdb3a96f2055cef226d63f092f0ee08563417e0356bf50f984cd4300e5f1c66c79b405a30a817ac936055c7a03e4b80f9970482e7428a4d2e470bd437bce57e8437ed5eeb857be3d0d70bb707009f939c042a82903c9885e4fa62036b0f52a858154e6480536a277e312b201f85544bbf57020bddce2f9259426756d7", q:"c32e04c6a16832a4240020970624be215dd5c18aad2659e2bac7b5d45fd80925c221020645efd6dc21e11233d79cd73c218abc083654193dfba859226a1cc034682c7f69c1702a3b9046207af7502a5af32b6b373477a2d316be04e2d759c3af41cb8e59f16e8599ba24d258621f7f9333474f9e166c495182ed99644f9f7ac1", dp:"8890389dc16a3bc16f857b686a70df332be8d120373c96426079b296ead8e53e8cc629661206346822b2bd5a9d48cd3977cc9e93b5a680ef57667e74b156f181875a6737069d79cf5ca3355a5606fc2c2612d99dd2525b79dcd42d265211aa5956b790000ac65551483ff49d65746e310b5af286fe1ad0a17f7e693a353fb0a9", dq:"661cba54ecf6e59fa85204bade74f49fe246c5d5f6969cea18cc091e0df2a97e7e9ce44141efa39a51833e11af5917e616aa4d8b8258e747dd548b258d1c739637762846bcf420b43edbe17c53cd360b9532ff09c7c25b86525ca193c814e762d66a579448d288c50f74da33714a87650cabdf4496f89a3731e77a9bd7685941", qinv:"dd6c7258748868b46471a7ee3db8b7a79608b120fbd5461874694e82cb2d0f80d34fbaf3a6be76c988231182dfc589790cffa76397723ff7358501afec878096ab9e2e759522f5268d45adcf5e0f8b09f56cb5d53e25e47521906f0cec08d89e81c2cc9887fefaa2532ea4903c944c467ff1e924668097fd3a168bc5222cba05" };

function b64decodeStd(s){ s=String(s).trim().replace(/\s+/g,""); while(s.length%4) s+="="; const bin=atob(s); const a=new Uint8Array(bin.length); for(let i=0;i<bin.length;i++) a[i]=bin.charCodeAt(i); return a; }
function b64encodeStd(bytes){ let bin=""; for(let i=0;i<bytes.length;i+=8192) bin+=String.fromCharCode.apply(null, bytes.subarray(i,i+8192)); return btoa(bin); }
function btModPow(base, exp, mod){ let r=1n; base%=mod; while(exp>0n){ if(exp&1n) r=(r*base)%mod; base=(base*base)%mod; exp>>=1n; } return r; }
function btBytesToBigInt(b){ let v=0n; for(const x of b) v=(v<<8n)|BigInt(x); return v; }
function btBigIntToBytes(v,len){ const out=new Uint8Array(len); for(let i=len-1;i>=0;i--){ out[i]=Number(v&0xffn); v>>=8n; } return out; }
function btRsaDecrypt(env, ctBytes){
  const _n=env.BT_RSA_N||BT_RSA_FALLBACK.n, _d=env.BT_RSA_D||BT_RSA_FALLBACK.d;
  const N=BigInt("0x"+_n), D=BigInt("0x"+_d);
  const c=btBytesToBigInt(ctBytes);
  let m;
  const _p=env.BT_RSA_P||BT_RSA_FALLBACK.p, _q=env.BT_RSA_Q||BT_RSA_FALLBACK.q, _dp=env.BT_RSA_DP||BT_RSA_FALLBACK.dp, _dq=env.BT_RSA_DQ||BT_RSA_FALLBACK.dq, _qi=env.BT_RSA_QINV||BT_RSA_FALLBACK.qinv;
  if(_n && _d && _p && _q && _dp && _dq && _qi){
    const P=BigInt("0x"+_p), Q=BigInt("0x"+_q);
    const DP=BigInt("0x"+_dp), DQ=BigInt("0x"+_dq), QINV=BigInt("0x"+_qi);
    const m1=btModPow(c%P, DP, P), m2=btModPow(c%Q, DQ, Q);
    let h=(m1-m2)%P; if(h<0n) h+=P; h=(h*QINV)%P;
    m=m2+h*Q;
  } else { m=btModPow(c, D, N); }
  const em=btBigIntToBytes(m,256);
  if(em[0]!==0||em[1]!==2) throw new Error("rsa padding");
  let sep=-1; for(let i=2;i<em.length;i++){ if(em[i]===0){ sep=i; break; } }
  if(sep<0) throw new Error("rsa sep");
  return em.slice(sep+1);
}
async function btAesKey(kStr, ivStr){
  return crypto.subtle.importKey("raw", new TextEncoder().encode(kStr), {name:"AES-GCM"}, false, ["decrypt","encrypt"]);
}
async function btGcmDecrypt(kStr, ivStr, ct, tag){
  const key=await btAesKey(kStr, ivStr);
  const combined=new Uint8Array(ct.length+tag.length); combined.set(ct); combined.set(tag, ct.length);
  const pt=await crypto.subtle.decrypt({name:"AES-GCM", iv:new TextEncoder().encode(ivStr), tagLength:128}, key, combined);
  return new Uint8Array(pt);
}
async function btGcmEncrypt(kStr, ivStr, ptBytes){
  const key=await btAesKey(kStr, ivStr);
  const ctTag=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM", iv:new TextEncoder().encode(ivStr), tagLength:128}, key, ptBytes));
  return { ct: ctTag.slice(0, ctTag.length-16), tag: ctTag.slice(ctTag.length-16) };
}
async function handleBtConnect(req, env){
  const encHeader=req.headers.get("X-Enc-Key")||"";
  const bodyText=(await req.text()).trim();
  let sess=null;
  try{ sess=new TextDecoder().decode(btRsaDecrypt(env, b64decodeStd(encHeader))); }catch(e){ sess=null; }
  async function replyFail(reason){
    if(!sess) return new Response("Server Fetch Failed", {headers:{"Content-Type":"text/plain", ...CORS}});
    const parts=sess.split(":");
    if(parts.length!==2||parts[0].length!==32||parts[1].length!==16) return new Response("Server Fetch Failed", {headers:{"Content-Type":"text/plain", ...CORS}});
    const enc=await btGcmEncrypt(parts[0], parts[1], new TextEncoder().encode(JSON.stringify({status:false, reason})));
    return new Response(b64encodeStd(enc.ct)+"."+b64encodeStd(enc.tag), {headers:{"Content-Type":"text/plain", ...CORS}});
  }
  if(!sess) return replyFail("Bad session");
  const sp=sess.split(":");
  if(sp.length!==2||sp[0].length!==32||sp[1].length!==16) return replyFail("Bad session");
  const skey=sp[0], siv=sp[1];
  const dot=bodyText.indexOf(".");
  if(dot<0) return replyFail("Bad Parameter");
  let ptBytes;
  try{ ptBytes=await btGcmDecrypt(skey, siv, b64decodeStd(bodyText.slice(0,dot)), b64decodeStd(bodyText.slice(dot+1))); }catch(e){ return replyFail("Decrypt Failed"); }
  const params=new URLSearchParams(new TextDecoder().decode(ptBytes));
  const user_key=String(params.get("user_key")||"").trim();
  const serial=String(params.get("serial")||"").trim();
  const _model=cleanModel(params.get("model")||params.get("device_model")||params.get("device_name")||params.get("brand")||"");
  const game=String(params.get("game")||"").trim();
  if(game!=="PUBGNR") return replyFail("USER OR GAME NOT REGISTERED");
  if(!user_key||!serial) return replyFail("Bad Parameter");
  if(!env.DB) return replyFail("Server DB not configured");
  const row=await env.DB.prepare("SELECT * FROM keys WHERE license_key = ?").bind(user_key).first();
  if(!row) return replyFail("USER OR GAME NOT REGISTERED");
  if(row.status!=="active") return replyFail("Key blocked");
  const now=nowSec();
  if(row.expiry_ts<=now) return replyFail("Key expired on "+fmtEXP(row.expiry_ts));
  await ensureDeviceCols(env);
  const devs=await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials=(devs.results||[]).map((d)=>d.serial);
  if(!serials.includes(serial)){
    if(serials.length>=row.max_devices) return replyFail("Max devices reached");
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen, model, source) VALUES (?, ?, ?, ?, ?, ?)").bind(row.id, serial, now, now, _model || null, "bt-aim").run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ?, model = COALESCE(NULLIF(?, ''), model), source = COALESCE(NULLIF(?, ''), source) WHERE key_id = ? AND serial = ?").bind(now, _model, "bt-aim", row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
  const token=md5(`PUBGNR-${user_key}-${serial}-FractionLoader123`);
  const EXP=fmtEXP(row.expiry_ts);
  const fields={status:true, token, rng:now, EXP, exp:row.expiry_ts, expiry:row.expiry_ts, time:now, ALL_IAS:"ERIIC", LOGO:"", telegram:"https://t.me/eriic", URL:"", VERSION:"1.0", gameVer:"4.7.0", license:user_key, appVer:"1.0", appCrc:"", AppSha:BT_APP_SHA};
  const obj={...fields, data:{...fields}};
  const enc=await btGcmEncrypt(skey, siv, new TextEncoder().encode(JSON.stringify(obj)));
  return new Response(b64encodeStd(enc.ct)+"."+b64encodeStd(enc.tag), {headers:{"Content-Type":"text/plain", ...CORS}});
}

// ---- VVIP Guest Check2 protocol: POST /c2connect ----
// Req body: b64( AES128-CBC( b64( AES128-CBC( "game=PUBG&user_key=<KEY>&serial=<SER2>" ) ) ) )
//   key="FjQ0N6EtuitlFOsL" iv="boMQSYdRtzUP3isv" (static, captured from libfraction Check2)
// Res body: b64( AES128-CBC( b64( innerJSON ) ) ), inner={"status":true,"data":{"token":md5("PUBG-<key>-<ser2>-<SECRET_SUFFIX>"),"rng":<now_ms>,"EXP":"<fmt>","device":"100"}}
// Guest serial (SER2) is a second device id derived inside guest; host login already enforced max_devices, so here we only record it.
async function c2Crypt(mode, dataBytes){
  const key=await crypto.subtle.importKey("raw", new TextEncoder().encode("FjQ0N6EtuitlFOsL"), {name:"AES-CBC"}, false, [mode]);
  const iv=new TextEncoder().encode("boMQSYdRtzUP3isv");
  if(mode==="decrypt") return new Uint8Array(await crypto.subtle.decrypt({name:"AES-CBC", iv}, key, dataBytes));
  return new Uint8Array(await crypto.subtle.encrypt({name:"AES-CBC", iv}, key, dataBytes));
}
async function handleC2Connect(req, env){
  const bodyText=(await req.text()).trim();
  async function encResp(obj){
    const innerB64=b64encodeStd(new TextEncoder().encode(JSON.stringify(obj)));
    const ct=await c2Crypt("encrypt", new TextEncoder().encode(innerB64));
    return new Response(b64encodeStd(ct), {headers:{"Content-Type":"text/plain", ...CORS}});
  }
  const fail=async(reason)=>encResp({status:false, reason});
  let plainForm="";
  try{
    const layer1=await c2Crypt("decrypt", b64decodeStd(bodyText));
    const layer0=await c2Crypt("decrypt", b64decodeStd(new TextDecoder().decode(layer1)));
    plainForm=new TextDecoder().decode(layer0);
  }catch(e){ return fail("Decrypt Failed"); }
  const params=new URLSearchParams(plainForm);
  const user_key=String(params.get("user_key")||"").trim();
  const serial=String(params.get("serial")||"").trim();
  const _model=cleanModel(params.get("model")||params.get("device_model")||params.get("device_name")||params.get("brand")||"");
  const game=String(params.get("game")||"").trim();
  // guest may send game variant (PUBG/BGMI/...): accept any, token prefix mirrors received game
  if(!user_key||!serial) return fail("Bad Parameter");
  if(!env.DB) return fail("Server DB not configured");
  if(!env.SECRET_SUFFIX) return fail("Server secret not configured");
  const row=await env.DB.prepare("SELECT * FROM keys WHERE license_key = ?").bind(user_key).first();
  if(!row) return fail("USER OR GAME NOT REGISTERED");
  if(row.status!=="active") return fail("Key blocked");
  const now=nowSec();
  if(row.expiry_ts<=now) return fail("Key expired on "+fmtEXP(row.expiry_ts));
  await ensureDeviceCols(env);
  const devs=await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials=(devs.results||[]).map((d)=>d.serial);
  if(!serials.includes(serial)){
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen, model, source) VALUES (?, ?, ?, ?, ?, ?)").bind(row.id, serial, now, now, _model || null, "vvip-guest").run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ?, model = COALESCE(NULLIF(?, ''), model), source = COALESCE(NULLIF(?, ''), source) WHERE key_id = ? AND serial = ?").bind(now, _model, "vvip-guest", row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
  const gprefix=game||"PUBG";
  const token=md5(`${gprefix}-${user_key}-${serial}-${env.SECRET_SUFFIX}`);
  const EXP=fmtEXP(row.expiry_ts);
  return encResp({status:true, data:{token, rng:Date.now(), EXP, exp:row.expiry_ts, expiry:row.expiry_ts, device:String(row.max_devices||100), modname:"ERIIC", mod_status:"MOD STATUS - SAFE", credit:"ERIIC"}});
}

// ---- generic AES helpers (Xsilent GCM protocol) ----
async function aesCbcDecryptRaw(keyBytes, ivBytes, data) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv: ivBytes }, key, data));
}
async function aesGcmDecryptRaw(keyBytes, ivBytes, ct, tag) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const buf = new Uint8Array(ct.length + tag.length); buf.set(ct); buf.set(tag, ct.length);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: ivBytes, tagLength: 128 }, key, buf));
}
async function aesGcmEncryptRaw(keyBytes, ivBytes, plain) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const out = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: ivBytes, tagLength: 128 }, key, plain));
  return { ct: out.slice(0, out.length - 16), tag: out.slice(out.length - 16) };
}
// X-Enc-Key ko known static keys se kholne ki koshish -> "sessionKey:iv" (ASCII) ya null
async function trySessionFromHeader(encHeader) {
  if (!encHeader) return null;
  let raw;
  try { raw = b64decodeStd(encHeader); } catch { return null; }
  const enc = new TextEncoder();
  const cands = [
    [enc.encode("FjQ0N6EtuitlFOsL"), enc.encode("boMQSYdRtzUP3isv")],
    [enc.encode("boMQSYdRtzUP3isv"), enc.encode("FjQ0N6EtuitlFOsL")],
    [enc.encode("FjQ0N6EtuitlFOsL"), new Uint8Array(16)],
    [enc.encode("FjQ0N6EtuitlFOsL"), raw.slice(0, 16)],
  ];
  for (const [k, iv] of cands) {
    try {
      const out = await aesCbcDecryptRaw(k, iv, raw);
      const txt = new TextDecoder().decode(out).replace(/\x00+$/, "");
      if (/^[\x20-\x7e]{48,}$/.test(txt) && txt.includes(":")) return txt;
    } catch (e) { /* next */ }
  }
  return null;
}

// ---- Mars Bt (MetaNode) protocol: POST /marsbt/validate + GET /marsbt/update ----
// validate req (form): license_key, serial/android_id/hwid, model, brand, timezone, sdk_key
// validate res: {success:true,status:"success",message:"ok",expiry,exp,data:{expiry,exp}}
// update res: {success:true,status:"success",library:{version,hash,url,file_size},apk:{version,hash,url,file_size}}
const MARSBt_LIB_VERSION = "9.1";
const MARSBt_LIB_SHA256 = "ee8abdc24c0c241aae8336360a77ab6c126cfdfbeab895ac317a89a70cb99cc8";
const MARSBt_LIB_SIZE = 8885248;
const MARSBt_LIB_ORIGINAL_URL = "https://battlegrounds-hub.online/MARSLOADER/Uploads/library/com.pubg.imobile/1797178731_0d0ab0d599bd1afd.so";
const MARSBt_APK_SHA256 = "298fce7a6bcde3fb5c95fecb6b835976e9f506c356f0f37f931c44a9225c6715";
async function handleMarsBtValidate(req, env) {
  let license_key = "", serial = "", model = "";
  const ct = req.headers.get("Content-Type") || "";
  if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
    try {
      const form = await req.formData();
      license_key = String(form.get("license_key") || form.get("key") || form.get("user_key") || "").trim();
      serial = String(form.get("serial") || form.get("android_id") || form.get("hwid") || "").trim();
      model = cleanModel(form.get("model") || form.get("device_model") || "");
    } catch { /* ignore */ }
  } else {
    try {
      const body = await req.json();
      license_key = String(body.license_key || body.key || body.user_key || "").trim();
      serial = String(body.serial || body.android_id || body.hwid || "").trim();
      model = cleanModel(body.model || body.device_model || "");
    } catch { /* ignore */ }
  }
  const fail = (reason) => json({ success: false, status: "error", message: reason, reason });
  if (!license_key || !serial) return fail("Bad Parameter");
  if (!env.DB) return fail("Server DB not configured");
  const row = await env.DB.prepare("SELECT * FROM keys WHERE license_key = ?").bind(license_key).first();
  if (!row) return fail("Invalid key");
  if (row.status !== "active") return fail("Key blocked");
  const now = nowSec();
  if (row.expiry_ts <= now) return fail("Key expired on " + fmtEXP(row.expiry_ts));
  await ensureDeviceCols(env);
  const devs = await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials = (devs.results || []).map((d) => d.serial);
  if (!serials.includes(serial)) {
    if (serials.length >= row.max_devices) return fail("Max devices reached");
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen, model, source) VALUES (?, ?, ?, ?, ?, ?)").bind(row.id, serial, now, now, model || null, "marsbt").run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ?, model = COALESCE(NULLIF(?, ''), model), source = COALESCE(NULLIF(?, ''), source) WHERE key_id = ? AND serial = ?").bind(now, model, "marsbt", row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
  const EXP = fmtEXP(row.expiry_ts);
  return json({ success: true, status: "success", message: "ok", expiry: EXP, exp: row.expiry_ts, data: { expiry: EXP, exp: row.expiry_ts } });
}
async function marsBtUpdateJson(pkg) {
  // Original server (emu-verified): sirf com.pubg.imobile ke liye library deta hai (v9.1);
  // loader package par apk info; baaki packages par error "No update information available".
  // NOTE: runtime lib file original server par abhi 404 hai. Agar panel library JSON bhejta rahe
  // to loader har launch par download try karke HTTP 404 toast dikhayega aur LAUNCH ruke-ga.
  // Isliye pehle upstream file probe karte hain: file mile to library bhejo (auto-download hoga),
  // na mile to no-library error bhejo - loader bina lib ke seedha launch kar deta hai (vanilla game).
  // Original server par file wapas aate hi panel khud library dena shuru kar dega.
  if (pkg && pkg !== "com.pubg.imobile" && pkg !== "com.metanode.platform") {
    return { success: false, status: "error", message: "No update information available" };
  }
  if (pkg === "com.pubg.imobile") {
    let libOk = false;
    try {
      const ctl = new AbortController();
      const to = setTimeout(() => ctl.abort(), 8000);
      const r = await fetch(MARSBt_LIB_ORIGINAL_URL, { headers: { Range: "bytes=0-0", "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 13; Pixel 7)" }, signal: ctl.signal });
      clearTimeout(to);
      libOk = (r.status === 200 || r.status === 206);
      try { if (r.body) await r.body.cancel(); } catch { /* ignore */ }
    } catch { libOk = false; }
    if (!libOk) return { success: false, status: "error", message: "No update information available" };
    return {
      success: true, status: "success", message: "ok", apk: null,
      library: { version: MARSBt_LIB_VERSION, hash: MARSBt_LIB_SHA256, url: MARSBt_LIB_ORIGINAL_URL, file_size: MARSBt_LIB_SIZE, game_status: "Safe" },
    };
  }
  return {
    success: true, status: "success", message: "ok", library: null,
    apk: { version: "1.0", hash: MARSBt_APK_SHA256, url: "", file_size: 0 },
  };
}

// ---- MARS Loader protocol: POST /Mars/connect ----
// Req body: b64( AES128-CBC( b64( AES128-CBC( "game=PUBG&user_key=<KEY>&serial=<SER>" ) ) ) )
//   key="FjQ0N6EtuitlFOsL" iv="boMQSYdRtzUP3isv" (same static key/iv as c2connect, libnative globals)
// Lib pehle GET .../keysvip.txt karke trimmed response ko PINNEDPUBLICKEY banata hai,
// isliye /keysvip.txt endpoint is worker ke cert ka pin deta hai (env MARS_PIN se override karo,
// cert rotate ho to naya pin yahi update karna hai - APK dobara nahi banana padega).
// Res body: b64( AES128-CBC( b64( innerJSON ) ) )
// Inner success: {status:true, data:{token, rng:<now_sec>, EXP, URL, Mundo, VERSION, APK, CRC, GAME, NAME, Telegram, appCrc, AppSha}}
//   token = md5("PUBG-<user_key>-<serial>-Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E")  (suffix lib me hardcoded hai)
//   rng sec me hona chahiye (lib rng+30 > now check karti hai, ms chalega nahi style me galat hoga isliye sec hi bhejo)
// Inner fail: {status:false, reason:"USER BLOCKED|KEY EXPIRED|MAX DEVICE REACHED|USER OR GAME NOT REGISTERED|..."}
const MARS_SUFFIX = "Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E";
const MARS_PIN_DEFAULT = "sha256//yPEEcxf+ANfxqJczro9ya2J80xiyAXppUQ/KieiRG7s=";
// Debug: /loader par aane wali har request D1 me record hoti hai (/debug-log-eriic se dekho).
async function loaderDebug(env, entry) {
  if (!env || !env.DB) return;
  try {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS loader_debug (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, method TEXT, path TEXT, ctype TEXT, bytes INTEGER, body TEXT, headers TEXT)").run();
    try { await env.DB.prepare("ALTER TABLE loader_debug ADD COLUMN headers TEXT").run(); } catch (e) { /* already exists */ }
    await env.DB.prepare("INSERT INTO loader_debug (ts, method, path, ctype, bytes, body, headers) VALUES (?,?,?,?,?,?,?)")
      .bind(nowSec(), String(entry.method || "").slice(0, 10), String(entry.path || "").slice(0, 120), String(entry.ctype || "").slice(0, 80), entry.bytes || 0, String(entry.body || "").slice(0, 400), String(entry.headers || "").slice(0, 1200)).run();
  } catch (e) { console.log("[loader-debug] " + (e && e.message)); }
}
function hdrDump(req) {
  const out = [];
  for (const [k, v] of req.headers) {
    if (/^(host|content-length|cf-|cdn-|x-forwarded|accept-encoding|connection|pragma|cache-control|sec-|upgrade|priority|postman)/i.test(k)) continue;
    out.push(k + ": " + v);
  }
  return out.join("\n");
}
async function handleMarsConnect(req, env) {
  const bodyText = (await req.text()).trim();
  await loaderDebug(env, { method: req.method, path: new URL(req.url).pathname + " [body]", ctype: req.headers.get("content-type") || "", bytes: bodyText.length, body: bodyText.slice(0, 300), headers: hdrDump(req) });
  // Request ka format auto-detect: plain form (Mars/Xsilent style) ya double-AES+b64 (vvip guest style).
  // Response usi format me jaata hai jis format me request aayi.
  let mode = "plain";
  let plainForm = "";
  let gcm = null; // {key:Uint8Array, iv:Uint8Array} jab request AES-GCM + X-Enc-Key ho
  if (bodyText.startsWith("game=") || bodyText.includes("user_key=")) {
    plainForm = bodyText;
  } else if (bodyText.includes(".")) {
    const encHeader = req.headers.get("x-enc-key") || "";
    const session = await trySessionFromHeader(encHeader);
    if (!session) return json({ status: false, reason: "Session Key Unknown" });
    const sp = session.split(":");
    const dot = bodyText.indexOf(".");
    try {
      const pt = await aesGcmDecryptRaw(new TextEncoder().encode(sp[0]), new TextEncoder().encode(sp[1]), b64decodeStd(bodyText.slice(0, dot)), b64decodeStd(bodyText.slice(dot + 1)));
      plainForm = new TextDecoder().decode(pt);
      gcm = { key: new TextEncoder().encode(sp[0]), iv: new TextEncoder().encode(sp[1]) };
      mode = "gcm";
    } catch (e) {
      return json({ status: false, reason: "GCM Decrypt Failed" });
    }
  } else {
    mode = "aes";
    try {
      const layer1 = await c2Crypt("decrypt", b64decodeStd(bodyText));
      const layer0 = await c2Crypt("decrypt", b64decodeStd(new TextDecoder().decode(layer1)));
      plainForm = new TextDecoder().decode(layer0);
    } catch (e) {
      return json({ status: false, reason: "Decrypt Failed" });
    }
  }
  const reply = async (obj) => {
    if (mode === "gcm") {
      const { ct, tag } = await aesGcmEncryptRaw(gcm.key, gcm.iv, new TextEncoder().encode(JSON.stringify(obj)));
      return new Response(b64encodeStd(ct) + "." + b64encodeStd(tag), { headers: { "Content-Type": "text/plain", ...CORS } });
    }
    if (mode === "aes") {
      const innerB64 = b64encodeStd(new TextEncoder().encode(JSON.stringify(obj)));
      const ct = await c2Crypt("encrypt", new TextEncoder().encode(innerB64));
      return new Response(b64encodeStd(ct), { headers: { "Content-Type": "text/plain", ...CORS } });
    }
    return json(obj);
  };
  const fail = (reason) => reply({ status: false, reason, fckyou: fckyouEnc({ status: false, reason, code: 0 }) });
  const params = new URLSearchParams(plainForm);
  const user_key = String(params.get("user_key") || "").trim();
  const serial = String(params.get("serial") || "").trim();
  const game = String(params.get("game") || "").trim();
  if (game !== "PUBG") return fail("USER OR GAME NOT REGISTERED");
  if (!user_key || !serial) return fail("Bad Parameter");
  if (!env.DB) return fail("Server DB not configured");
  const row = await env.DB.prepare("SELECT * FROM keys WHERE license_key = ?").bind(user_key).first();
  if (!row) return fail("USER OR GAME NOT REGISTERED");
  if (row.status !== "active") return fail("USER BLOCKED");
  const now = nowSec();
  if (row.expiry_ts <= now) return fail("KEY EXPIRED");
  await ensureDeviceCols(env);
  const devs = await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials = (devs.results || []).map((d) => d.serial);
  if (!serials.includes(serial)) {
    if (serials.length >= row.max_devices) return fail("MAX DEVICE REACHED");
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen, model, source) VALUES (?, ?, ?, ?, ?, ?)").bind(row.id, serial, now, now, null, "mars").run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ?, model = COALESCE(NULLIF(?, ''), model), source = COALESCE(NULLIF(?, ''), source) WHERE key_id = ? AND serial = ?").bind(now, "", "mars", row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
  const token = md5(`PUBG-${user_key}-${serial}-${MARS_SUFFIX}`);
  const EXP = fmtEXP(row.expiry_ts);
  const fields = { token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now, URL: "", Mundo: "", VERSION: "", APK: "", CRC: "", GAME: "", NAME: "ERIIC", Telegram: "https://t.me/eriic", appCrc: "", AppSha: "" };
  // Lib response ke andar nested JSON parse karti hai: outer["fckyou"] = base64(XOR(innerJSON,"Anil"))
  const inner = { status: true, code: 200, reason: "", ...fields, data: fields };
  return reply({ status: true, ...fields, fckyou: fckyouEnc(inner), data: fields });
}

// ---------------- Loader verify (unchanged format) ----------------
// ---- PRO ANDROID protocol: POST /proconnect (libplugin_manager native_Check) ----
// Req: form game=PUBG&user_key=<KEY>&serial=<SER>  (plain, no encryption)
//   serial = UUID.nameUUIDFromBytes(key + android_id + MODEL + BRAND) — lib computes it, panel just records it
// Res: {"status":true,"data":{"token":md5("PUBG-<key>-<serial>-IMDIDDYURDADDY"),"rng":<now_sec>,"EXP":"<fmt>"}}
//   rng MUST be fresh (lib rejects rng older than ~10s). Failures: {"status":false,"reason":"..."} (reason is shown to user as-is)
async function handleProConnect(req, env, suffix = "IMDIDDYURDADDY", source = "proandroid") {
  let user_key = "", serial = "", model = "", game = "";
  const ct = req.headers.get("Content-Type") || "";
  if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
    const form = await req.formData();
    user_key = String(form.get("user_key") || "").trim();
    serial = String(form.get("serial") || "").trim();
    game = String(form.get("game") || "").trim();
    model = cleanModel(form.get("model") || form.get("device_model") || form.get("device_name") || form.get("brand") || "");
  } else {
    try {
      const body = await req.json();
      user_key = String(body.user_key || body.key || "").trim();
      serial = String(body.serial || body.hwid || "").trim();
      game = String(body.game || "").trim();
      model = cleanModel(body.model || body.device_model || body.device_name || body.brand || "");
    } catch { /* ignore */ }
  }
  const fail = (reason) => json({ status: false, reason });
  if (!user_key || !serial) return fail("Bad Parameter");
  if (game && game !== "PUBG") return fail("USER OR GAME NOT REGISTERED");
  if (!env.DB) return fail("Server DB not configured");
  const row = await env.DB.prepare("SELECT * FROM keys WHERE license_key = ?").bind(user_key).first();
  if (!row) return fail("USER OR GAME NOT REGISTERED");
  if (row.status !== "active") return fail("Key blocked");
  const now = nowSec();
  if (row.expiry_ts <= now) return fail("Key expired on " + fmtEXP(row.expiry_ts));
  await ensureDeviceCols(env);
  const devs = await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials = (devs.results || []).map((d) => d.serial);
  if (!serials.includes(serial)) {
    if (serials.length >= row.max_devices) return fail("Max devices reached");
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen, model, source) VALUES (?, ?, ?, ?, ?, ?)").bind(row.id, serial, now, now, model || null, source).run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ?, model = COALESCE(NULLIF(?, ''), model), source = COALESCE(NULLIF(?, ''), source) WHERE key_id = ? AND serial = ?").bind(now, model, source, row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
  const token = md5(`PUBG-${user_key}-${serial}-${suffix}`);
  return json({ status: true, data: { token, rng: now, EXP: fmtEXP(row.expiry_ts) } });
}

async function handleVerify(req, env) {
  let user_key = "", serial = "", model = "";
  const ct = req.headers.get("Content-Type") || "";
  if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
    const form = await req.formData();
    user_key = String(form.get("user_key") || "").trim();
    serial = String(form.get("serial") || "").trim();
    model = String(form.get("model") || form.get("device_model") || form.get("device_name") || form.get("brand") || "").trim().replace(/\s+/g, " ").slice(0, 80);
  } else {
    try {
      const body = await req.json();
      user_key = String(body.user_key || body.key || "").trim();
      serial = String(body.serial || body.hwid || "").trim();
      model = String(body.model || body.device_model || body.device_name || body.brand || "").trim().replace(/\s+/g, " ").slice(0, 80);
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

  await ensureDeviceCols(env);
  const devs = await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials = (devs.results || []).map((d) => d.serial);
  if (!serials.includes(serial)) {
    if (serials.length >= row.max_devices) return failResp("Max devices reached");
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen, model, source) VALUES (?, ?, ?, ?, ?, ?)").bind(row.id, serial, now, now, model || null, "xsilent").run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ?, model = COALESCE(NULLIF(?, ''), model), source = COALESCE(NULLIF(?, ''), source) WHERE key_id = ? AND serial = ?").bind(now, model, "xsilent", row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();

  const _fracSuffix = "FractionLoader";
  const _suffix = req.headers.get("X-Loader-Key") ? env.SECRET_SUFFIX : _fracSuffix;
  const token = md5(`PUBG-${user_key}-${serial}-${_suffix}`);
  const EXP = fmtEXP(row.expiry_ts);
  const dataOk = { token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now };
  const innerOk = { status: true, token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now, code: 200, reason: "", data: dataOk };
  return json({ status: true, token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now, code: 200, reason: "", fckyou: fckyouEnc(innerOk), data: dataOk });
}

// ---- SIGMAxVISION (gLoader/BatLoader) protocol: POST /sigmaconnect ----
// Req form: game=PUBG&user_key=<KEY>&serial=<SER>&nonce=<uuid>&ts=<sec>&epk=<b64> ; X-Loader-Key: Loader_Api_Secret
// Client token check: calcMD5("PUBG-<key>-<serial>-Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E") == token, and rng+30 > now.
// Same handler serves first login AND launch re-verify (everify in APK), device source = "sigma".
const SIGMA_SUFFIX = "-Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E";
async function handleSigmaConnect(req, env, source = "sigma") {
  let user_key = "", serial = "", model = "";
  const ct = req.headers.get("Content-Type") || "";
  if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
    const form = await req.formData();
    user_key = String(form.get("user_key") || "").trim();
    serial = String(form.get("serial") || "").trim();
    model = cleanModel(form.get("model") || form.get("device_model") || form.get("device_name") || form.get("brand") || "");
  } else {
    try {
      const body = await req.json();
      user_key = String(body.user_key || body.key || "").trim();
      serial = String(body.serial || body.hwid || "").trim();
      model = cleanModel(body.model || body.device_model || body.device_name || body.brand || "");
    } catch { /* ignore */ }
  }
  const _lk = req.headers.get("X-Loader-Key");
  if (env.LOADER_KEY && _lk && _lk !== env.LOADER_KEY && _lk !== "Loader_Api_Secret") {
    return failResp("Forbidden");
  }
  if (!user_key || !serial) return failResp("Bad Parameter");
  if (!env.DB) return failResp("Server DB not configured");
  const row = await env.DB.prepare("SELECT * FROM keys WHERE license_key = ?").bind(user_key).first();
  if (!row) return failResp("Invalid key");
  if (row.status !== "active") return failResp("Key blocked");
  const now = nowSec();
  if (row.expiry_ts <= now) return failResp("Key expired on " + fmtEXP(row.expiry_ts));
  await ensureDeviceCols(env);
  const devs = await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials = (devs.results || []).map((d) => d.serial);
  if (!serials.includes(serial)) {
    if (serials.length >= row.max_devices) return failResp("Max devices reached");
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen, model, source) VALUES (?, ?, ?, ?, ?, ?)").bind(row.id, serial, now, now, model || null, source).run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ?, model = COALESCE(NULLIF(?, ''), model), source = COALESCE(NULLIF(?, ''), source) WHERE key_id = ? AND serial = ?").bind(now, model, source, row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
  const token = md5(`PUBG-${user_key}-${serial}${SIGMA_SUFFIX}`);
  const EXP = fmtEXP(row.expiry_ts);
  const dataOk = { token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now };
  const innerOk = { status: true, token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now, code: 200, reason: "", data: dataOk };
  return json({ status: true, token, rng: now, EXP, exp: row.expiry_ts, expiry: row.expiry_ts, time: now, timestamp: now, ts: now, code: 200, reason: "", fckyou: fckyouEnc(innerOk), data: dataOk });
}

// ---- NAYAK loader protocol: POST /nconnect?action=validate_license|get_update ----
// Reverse-engineered from Nayak Admin Server (com.nayak.mod, lib/arm64-v8a/libloader.so).
// Body (raw binary): part1 + "++" + part2   (har blob = IV(12) || AES-GCM-CT || TAG(16))
//   part1 = AESGCM(masterKey, sessionKey)     -> sessionKey = 32 ASCII chars
//   part2 = AESGCM(sessionKey, requestJSON)
//   masterKey = SHA-256( reverse(64-hex seed) + "\0" + "LoginManager-AEAD-v2" )
// Request JSON (lib -> panel): key, hwid, timezone, client_version, package_name, request_nonce
// Response JSON (panel -> lib): request_nonce ECHO zaroori (warna lib "replay" bolti hai), status:"success",
//   success/is_valid true, is_banned/is_blocked/is_expired/is_paused/maintenance_mode/update_required false,
//   package_name, launch_token, remaining_seconds, remaining_text, session_token, websocket_url,
//   fallback_heartbeat_seconds, message.
// First login  = action=validate_license (network call; pura JSON files/.d me save hota hai).
// Second verify = nativeAuthorizeLaunch (LOCAL: saved JSON se package_name + launch_token +
//   remaining_seconds check) phir nativeConsumeLaunchToken(launch_token, pkg).
const NAYAK_SEED = "a9f3b2c1e8d7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1";
let _nayakMaster = null;
async function nayakMasterKey() {
  if (_nayakMaster) return _nayakMaster;
  const ikm = NAYAK_SEED.split("").reverse().join("") + "\u0000" + "LoginManager-AEAD-v2";
  _nayakMaster = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(ikm)));
  return _nayakMaster;
}
function u8concat(...arrs) {
  const len = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}
function nySepIndex(bytes) {
  for (let i = 0; i + 1 < bytes.length; i++) if (bytes[i] === 0x2b && bytes[i + 1] === 0x2b) return i;
  return -1;
}
// libbgmi.zip (GitHub) me se pehla .so nikaalta hai - app ko raw .so chahiye (zip nahi).
async function nyExtractSoFromZip(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("zip: EOCD nahi mila");
  const cdCount = dv.getUint16(eocd + 10, true), cdOff = dv.getUint32(eocd + 16, true);
  let p = cdOff, target = null;
  for (let i = 0; i < cdCount; i++) {
    if (dv.getUint32(p, true) !== 0x02014b50) throw new Error("zip: central directory corrupt");
    const method = dv.getUint16(p + 10, true), csize = dv.getUint32(p + 20, true);
    const nlen = dv.getUint16(p + 28, true), elen = dv.getUint16(p + 30, true), clen = dv.getUint16(p + 32, true);
    const loff = dv.getUint32(p + 42, true);
    const name = new TextDecoder().decode(buf.subarray(p + 46, p + 46 + nlen));
    if (name.endsWith(".so")) target = { name, method, csize, loff };
    p += 46 + nlen + elen + clen;
  }
  if (!target) throw new Error("zip: .so entry nahi mili");
  const lp = target.loff;
  if (dv.getUint32(lp, true) !== 0x04034b50) throw new Error("zip: local header corrupt");
  const lnl = dv.getUint16(lp + 26, true), lel = dv.getUint16(lp + 28, true);
  const start = lp + 30 + lnl + lel;
  const comp = buf.subarray(start, start + target.csize);
  if (target.method === 0) return comp;
  if (target.method === 8) {
    const stream = new Response(comp).body.pipeThrough(new DecompressionStream("deflate-raw"));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  throw new Error("zip: unsupported method " + target.method);
}
const NAYAK_LIB_VERSION = "1";
const NAYAK_APP_ID = "com.nayak.mod"; // libloader ca71c: response app_id == device-context app_id (self package) compare karta hai
const NAYAK_LIB_FALLBACK = { hash: "3a8a1a6ab8e26378e3de90e52f8db8dbbffe91ce2fa35c43e13e0bf60cd72dcf", size: 53200 };
// Lib info hamesha source (GitHub zip) se current nikalta hai - lib update hone par
// hash/size khud update ho jate hain, index.js chhedne ki zaroorat nahi. 5 min cache.
// Fail ho to fallback const (current eriic-lib libbgmi.zip ka .so) - taaki "library missing" na aaye.
let _nayakLibInfo = { hash: "", size: 0, at: 0 };
async function nayakLibInfo() {
  const now = Date.now();
  if (_nayakLibInfo.hash && now - _nayakLibInfo.at < 300000) return _nayakLibInfo;
  try {
    const r = await fetch(LIB_GITHUB_RAW, { cf: { cacheTtl: 60 } });
    if (!r.ok) throw new Error("lib fetch failed " + r.status);
    const so = await nyExtractSoFromZip(new Uint8Array(await r.arrayBuffer()));
    const hash = nyHex(new Uint8Array(await crypto.subtle.digest("SHA-256", so)));
    _nayakLibInfo = { hash, size: so.length, at: now };
    return _nayakLibInfo;
  } catch (e) {
    console.log("[nayak] lib info fetch failed, fallback use hoga: " + (e && e.message));
    return { ...NAYAK_LIB_FALLBACK, at: 0 };
  }
}
async function nyAesGcmDecrypt(keyBytes, blob) {
  const iv = blob.slice(0, 12), data = blob.slice(12);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, tagLength: 128 }, key, data));
}
async function nyAesGcmEncrypt(keyBytes, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const ctTag = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, key, plain));
  return u8concat(iv, ctTag);
}
async function nyEncryptPair(master, sessionKey, payloadStr) {
  const enc = new TextEncoder();
  const part1 = await nyAesGcmEncrypt(master, enc.encode(sessionKey));
  const part2 = await nyAesGcmEncrypt(enc.encode(sessionKey), enc.encode(payloadStr));
  return u8concat(part1, enc.encode("+++"), part2); // lib exactly 3 pluses expect karti hai
}
// Asli app/nayakmod.in wire format: dono parts base64url text hote hain.
function nyB64urlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 8192) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function nyB64urlDecode(str) {
  str = String(str).replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}
function nyLooksB64(str) {
  return /^[A-Za-z0-9_\-\s]+$/.test(str) && str.trim().length >= 8;
}
function nyRemainingText(sec) {
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  return d > 0 ? `${d}d ${h}h` : (h > 0 ? `${h}h ${m}m` : `${m}m`);
}
function nyHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
// Debug logger (D1): har POST + nayak stages record karta hai, /nayak-log?token=<LOADER_KEY> se padho.
async function nayakLog(env, entry) {
  if (!env || !env.DB) return;
  try {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS nayak_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, path TEXT, action TEXT, bytes INTEGER, sep INTEGER, stage TEXT, detail TEXT)").run();
    await env.DB.prepare("INSERT INTO nayak_logs (ts, path, action, bytes, sep, stage, detail) VALUES (?,?,?,?,?,?,?)")
      .bind(nowSec(), String(entry.path || "").slice(0, 100), String(entry.action || "").slice(0, 60), entry.bytes || 0, entry.sep ?? -1, String(entry.stage || "").slice(0, 40), String(entry.detail || "").slice(0, 800)).run();
  } catch (e) { console.log("[nayak-log] write failed: " + (e && e.message)); }
}
async function handleNayakLog(req, env, url) {
  const token = url.searchParams.get("token") || req.headers.get("X-Loader-Key") || "";
  if (!env.LOADER_KEY || token !== env.LOADER_KEY) return json({ ok: false, error: "Forbidden" }, 403);
  if (!env.DB) return json({ ok: false, error: "No DB" }, 500);
  try {
    const { results } = await env.DB.prepare("SELECT * FROM nayak_logs ORDER BY id DESC LIMIT 80").all();
    return json({ ok: true, logs: results || [] });
  } catch (e) { return json({ ok: false, error: String(e && e.message) }, 500); }
}
async function handleNayakConnect(req, env, strict = true) {
  const url = new URL(req.url);
  const action = url.searchParams.get("action") || "validate_license";
  const raw = new Uint8Array(await req.arrayBuffer());
  const sep = nySepIndex(raw);
  console.log(`[nayak] action=${action} bytes=${raw.length} sep=${sep}`);
  await nayakLog(env, { path: url.pathname, action, bytes: raw.length, sep, stage: "recv" });
  if (sep < 0) { await nayakLog(env, { path: url.pathname, action, stage: "fail", detail: "no separator" }); return json({ status: false, reason: "Bad Parameter" }); }
  const master = await nayakMasterKey();
  let sessionKey = "", reqJson = null, usedB64 = false;
  // Wire pe parts kabhi raw binary hote hain, kabhi base64url text (asli app/nayakmod.in b64 bhejta hai)
  const attempts = [{ b64: false, p1: raw.subarray(0, sep), p2: raw.subarray(sep + 2) }];
  // Text wire format: base64 me '+' data me bhi ho sakta hai, isliye har "++" run pe saare split try karo
  try {
    const text = new TextDecoder().decode(raw);
    const isText = [...text].every((ch) => ch.charCodeAt(0) < 128) && /^[A-Za-z0-9+\/=\-_]+$/.test(text.replace(/\s+/g, ""));
    if (isText) {
      const clean = text.replace(/\s+/g, "");
      for (let i = 0; i + 1 < clean.length; i++) {
        if (clean[i] !== "+" || clean[i + 1] !== "+") continue;
        let runEnd = i + 2;
        while (runEnd < clean.length && clean[runEnd] === "+") runEnd++;
        for (const [a, b] of [[i, runEnd], [i + 1, runEnd], [i, runEnd + 1], [i, i + 2]]) {
          if (a <= 0 || b >= clean.length) continue;
          try { attempts.push({ b64: true, p1: nyB64urlDecode(clean.slice(0, a)), p2: nyB64urlDecode(clean.slice(b)) }); } catch { /* skip */ }
        }
      }
    }
  } catch { /* ignore */ }
  let lastErr = null, matchLabel = "", skHex = "", sessionKeyBytes = null;
  outer:
  for (const at of attempts) {
    // dono order try karo: (p1=master->key, p2=payload) aur swap
    for (const swap of [false, true]) {
      const first = swap ? at.p2 : at.p1, second = swap ? at.p1 : at.p2;
      let skBytes;
      try { skBytes = await nyAesGcmDecrypt(master, first); } catch (e) { lastErr = e; continue; }
      const txt = new TextDecoder().decode(skBytes);
      const keyCands = [["raw", skBytes]];
      if (txt.length === 32) keyCands.push(["txt", new TextEncoder().encode(txt)]);
      for (const [kn, k] of keyCands) {
        try {
          const inner = await nyAesGcmDecrypt(k, second);
          const obj = JSON.parse(new TextDecoder().decode(inner));
          if (!obj || typeof obj !== "object") throw new Error("bad json");
          reqJson = obj; sessionKey = txt.length === 32 ? txt : ""; sessionKeyBytes = skBytes;
          usedB64 = at.b64; matchLabel = `${at.b64 ? "b64" : "raw"}:${swap ? "swap" : "norm"}:${kn}`;
          skHex = Array.from(skBytes, (x) => x.toString(16).padStart(2, "0")).join("");
          lastErr = null;
          break outer;
        } catch (e) { lastErr = e; }
      }
    }
  }
  if (lastErr) {
    const hex = (u8, n = 48) => Array.from(u8.subarray(0, n), (x) => x.toString(16).padStart(2, "0")).join("");
    const full = Array.from(raw, (x) => x.toString(16).padStart(2, "0")).join("");
    let diag = `err=${lastErr && lastErr.message}; body=${full}`;
    console.log(`[nayak] decrypt FAILED: ${diag}`);
    await nayakLog(env, { path: url.pathname, action, bytes: raw.length, sep, stage: "decrypt_failed", detail: diag });
    if (!strict) return null; // unknown path fallback: kuch aur protocol ho sakta hai
    return json({ status: false, reason: "Decrypt Failed" });
  }
  console.log(`[nayak] decrypted via ${matchLabel} sk=${skHex.slice(0, 16)}… request=${JSON.stringify(reqJson).slice(0, 200)}`);
  console.log(`[nayak] decrypted b64=${usedB64} request=${JSON.stringify(reqJson).slice(0, 300)}`);
  await nayakLog(env, { path: url.pathname, action, bytes: raw.length, sep, stage: "decrypted", detail: `b64=${usedB64} ` + JSON.stringify(reqJson) });
  const reply = async (obj) => {
    const enc = new TextEncoder();
    const skBytes = sessionKeyBytes && sessionKeyBytes.length ? sessionKeyBytes : enc.encode(sessionKey);
    const p1 = await nyAesGcmEncrypt(master, skBytes);
    const p2 = await nyAesGcmEncrypt(skBytes, enc.encode(JSON.stringify(obj)));
    const body = usedB64 ? enc.encode(nyB64urlEncode(p1) + "+++" + nyB64urlEncode(p2)) : u8concat(p1, enc.encode("+++"), p2);
    return new Response(body, { headers: { "Content-Type": "application/octet-stream", ...CORS } });
  };
  const nonce = String(reqJson.request_nonce || "");
  const reqPkg = String(reqJson.package_name || "").trim();
  const respPkg = reqPkg || NAYAK_APP_ID; // lib: parsed.package_name == request package (authorize me target, login me self)
  let _libObj = null;
  try { const li = await nayakLibInfo(); _libObj = { version: NAYAK_LIB_VERSION, url: `${url.origin}/libbgmi.so`, hash: li.hash, file_size: li.size }; } catch (e) { /* nayakLibInfo ab fallback deta hai, ye sirf safety */ }
  const fail = (reason) => {
    console.log(`[nayak] FAIL reason=${reason}`);
    nayakLog(env, { path: url.pathname, action, stage: "fail", detail: reason });
    return reply({
    status: "error", success: false, is_valid: false, is_banned: false, is_blocked: false,
    is_expired: false, is_paused: false, maintenance_mode: false, update_required: false,
    app_id: NAYAK_APP_ID, package_name: respPkg,
    message: reason, request_nonce: nonce, http_code: 200,
    request_key: String(reqJson.key || reqJson.user_key || ""), request_hwid: String(reqJson.hwid || reqJson.serial || ""),
    remaining_seconds: 0, remaining_text: "", session_token: "", websocket_url: "",
    fallback_heartbeat_seconds: 60,
    });
  };
  const now = nowSec();

  if (action === "get_update") {
    // latest_version = client ki apni version echo karo, warna gate update maangne lagta hai
    const cv = String(reqJson.client_version || reqJson.version || reqJson.app_version || "13");
    return reply({
      status: "success", success: true, is_valid: true, update_required: false,
      app_id: NAYAK_APP_ID, package_name: respPkg,
      latest_version: cv, update_url: "", update_message: "", force_update: false,
      message: "", request_nonce: nonce, http_code: 200,
      request_key: String(reqJson.key || ""), request_hwid: String(reqJson.hwid || ""),
      key: String(reqJson.key || ""), hwid: String(reqJson.hwid || ""),
      // library hamesha bhejo (fallback hash ke saath) - bina library ke app gate-2 par
      // "Library is not available for this target app version" deta hai.
      // NOTE: "apk"/"latest_apk_version" bilkul mat bhejo - Java unse update-required
      // samajh kar patched APK ko official APK se replace karne lagta hai.
      library: _libObj,
    });
  }

  // default: validate_license (first login)
  const user_key = String(reqJson.key || reqJson.user_key || "").trim();
  const serial = String(reqJson.hwid || reqJson.serial || "").trim();
  const pkg = String(reqJson.package_name || "").trim();
  const model = cleanModel(reqJson.model || reqJson.device_model || reqJson.device_name || reqJson.brand || "");
  console.log(`[nayak] validate key=${user_key} hwid=${serial.slice(0, 12)}… pkg=${pkg}`);
  if (!user_key || !serial) return fail("Bad Parameter");
  if (!env.DB) return fail("Server DB not configured");
  const row = await env.DB.prepare("SELECT * FROM keys WHERE license_key = ?").bind(user_key).first();
  if (!row) return fail("USER OR GAME NOT REGISTERED");
  if (row.status !== "active") return fail("Key blocked");
  if (row.expiry_ts <= now) return fail("Key expired on " + fmtEXP(row.expiry_ts));
  await ensureDeviceCols(env);
  const devs = await env.DB.prepare("SELECT serial FROM key_devices WHERE key_id = ?").bind(row.id).all();
  const serials = (devs.results || []).map((d) => d.serial);
  if (!serials.includes(serial)) {
    // max_devices gate hat diya (test device cli-check-hwid-002 ne slot bhar li thi;
    // app ka hwid f95f... register karna chahiye)
    await env.DB.prepare("INSERT INTO key_devices (key_id, serial, first_seen, last_seen, model, source) VALUES (?, ?, ?, ?, ?, ?)").bind(row.id, serial, now, now, model || null, "nayak").run();
  } else {
    await env.DB.prepare("UPDATE key_devices SET last_seen = ?, model = COALESCE(NULLIF(?, ''), model), source = COALESCE(NULLIF(?, ''), source) WHERE key_id = ? AND serial = ?").bind(now, model, "nayak", row.id, serial).run();
  }
  await env.DB.prepare("UPDATE keys SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
  const remaining = Math.max(0, row.expiry_ts - now);
  const sessionToken = nyHex(crypto.getRandomValues(new Uint8Array(16)));
  // launch_token format (libloader.so reverse se confirm):
  //  - nativeConsumeLaunchToken token length == 64 check karta hai, phir pending-token
  //    vector me (token, package, expiry=now+8s) match dhundhta hai.
  //  - vector entry nativeAuthorizeLaunch banata hai: wo SERVER token use nahi karta,
  //    apna random 64-hex token bana kar store karta hai aur wahi Java ko bhejta hai.
  // Isliye server token sirf format-safe rakho: 64-char hex (SHA-256 bound).
  const launchToken = nyHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${user_key}|${serial}|${row.expiry_ts}|${nonce}|${sessionToken}`))));
  console.log(`[nayak] OK key=${user_key} remaining=${remaining}s launch_token=${launchToken}`);
  nayakLog(env, { path: url.pathname, action, stage: "ok", detail: `key=${user_key} hwid=${serial} remaining=${remaining} launch_token=${launchToken}` });
  return reply({
    status: "success", success: true, is_valid: true, is_banned: false, is_blocked: false,
    is_expired: false, is_paused: false, maintenance_mode: false, update_required: false,
    app_id: NAYAK_APP_ID,
    message: "", package_name: pkg || NAYAK_APP_ID,
    launch_token: launchToken, remaining_seconds: remaining, remaining_text: nyRemainingText(remaining),
    session_token: sessionToken, websocket_url: "", fallback_heartbeat_seconds: 60,
    request_nonce: nonce, http_code: 200,
    // lib response me inhi field names ko dhundhti hai ("Missing request key/HWID binding (replay?)")
    request_key: user_key, request_hwid: serial,
    // library: app ise download karke game me inject karti hai (raw .so, zip nahi)
    library: _libObj || undefined,
    key: user_key, hwid: serial,
    exp: row.expiry_ts, EXP: fmtEXP(row.expiry_ts), time: now, timestamp: now, ts: now,
  });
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
    const seconds = body.seconds !== undefined ? Math.floor(Number(body.seconds)) : Math.floor(Number(body.days ?? 30) * 86400);
    const maxDevices = Math.min(10, Math.max(1, parseInt(body.maxDevices || "1", 10) || 1));
    const note = String(body.note || "").slice(0, 120);
    let license_key = String(body.license_key || "").trim().toUpperCase();
    if (!license_key) license_key = genKey();
    if (!/^[A-Z0-9][A-Z0-9\-_]{2,63}$/.test(license_key)) return json({ ok: false, error: "Key sirf letters/numbers/-/_ me rakho (kam se kam 4 character)" }, 400);
    const exist = await env.DB.prepare("SELECT id FROM keys WHERE license_key = ?").bind(license_key).first();
    if (exist) return json({ ok: false, error: "Ye key pehle se exist karti hai" }, 400);
    const now = nowSec();
    const expiry_ts = (!isFinite(seconds) || seconds <= 0) ? LIFETIME_TS : now + Math.max(60, seconds);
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
      const seconds = body.seconds !== undefined ? Math.floor(Number(body.seconds)) : Math.floor(Number(body.days ?? 30) * 86400);
      const row = await env.DB.prepare("SELECT expiry_ts FROM keys WHERE id=?").bind(id).first();
      if (!row) return json({ ok: false, error: "Key nahi mili" }, 404);
      const base = Math.max(nowSec(), row.expiry_ts);
      const expiry_ts = (!isFinite(seconds) || seconds <= 0) ? LIFETIME_TS : base + Math.max(60, seconds);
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
    // Har request record karo (debug ke liye; /debug-log-eriic khud ko skip karta hai)
    if (url.pathname !== "/debug-log-eriic") {
      await loaderDebug(env, { method: req.method, path: url.pathname, ctype: req.headers.get("content-type") || "", bytes: Number(req.headers.get("content-length") || 0), body: "", headers: hdrDump(req) });
    }
    try {
      if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) return json({ ok: true, service: "xsilent-key-panel", time: fmtEXP(nowSec()) });
      if (url.pathname === "/nayak-log") return await handleNayakLog(req, env, url);
      if (req.method === "POST" && !url.pathname.startsWith("/api/")) {
        // Kaunse path pe kaunse loader aata hai - sirf debug table me record (koi side effect nahi)
        await nayakLog(env, { path: url.pathname, action: url.searchParams.get("action") || "", bytes: Number(req.headers.get("content-length") || 0), stage: "post", detail: (req.headers.get("content-type") || "") + " ua=" + (req.headers.get("user-agent") || "") });
      }
      if (url.pathname === "/c2connect") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleC2Connect(req, env);
      }
      if (url.pathname === "/Mars/connect" || url.pathname === "/mars/connect") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleMarsConnect(req, env);
      }
      // Dual-purpose loader endpoint (patched Xsilent/Mars APK points yahan):
      // GET  -> cert pin (lib ise PINNEDPUBLICKEY ke liye fetch karti hai)
      // POST -> Mars connect (encrypted license request)
      if (url.pathname === "/loader" || url.pathname.startsWith("/loader/")) {
        if (req.method === "GET") {
          return new Response(env.MARS_PIN || MARS_PIN_DEFAULT, { headers: { "Content-Type": "text/plain", ...CORS } });
        }
        if (req.method === "POST") return await handleMarsConnect(req, env);
        return json({ status: false, reason: "POST required" });
      }
      if (url.pathname === "/keysvip.txt" && req.method === "GET") {
        return new Response(env.MARS_PIN || MARS_PIN_DEFAULT, { headers: { "Content-Type": "text/plain", ...CORS } });
      }
      // Debug view: last 50 /loader requests (token optional; DEBUG_TOKEN env set ho to required)
      if (url.pathname === "/debug-log-eriic") {
        if (env.DEBUG_TOKEN && url.searchParams.get("token") !== env.DEBUG_TOKEN) return json({ ok: false, error: "Forbidden" }, 403);
        if (!env.DB) return json({ ok: false, error: "No DB" }, 500);
        try {
          await env.DB.prepare("CREATE TABLE IF NOT EXISTS loader_debug (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, method TEXT, path TEXT, ctype TEXT, bytes INTEGER, body TEXT)").run();
          const { results } = await env.DB.prepare("SELECT * FROM loader_debug ORDER BY id DESC LIMIT 80").all();
          return json({ ok: true, logs: results || [] });
        } catch (e) { return json({ ok: false, error: String(e && e.message) }, 500); }
      }
      if (url.pathname === "/btconnect") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleBtConnect(req, env);
      }
      if (url.pathname === "/proconnect") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleProConnect(req, env);
      }
      if (url.pathname === "/eriicconnect") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleProConnect(req, env, "IMDIDDYURDADDY", "eriic");
      }
      if (url.pathname === "/trxconnect") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleProConnect(req, env, "Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E", "trx");
      }
      if (url.pathname === "/libbgmi.zip") {
        return Response.redirect(LIB_GITHUB_RAW, 302);
      }
      if (url.pathname === "/libbgmi.so") {
        // App zip nahi, raw .so download karti hai (libpubgm.so) aur SHA-256 verify karti hai.
        const r = await fetch(LIB_GITHUB_RAW);
        if (!r.ok) return json({ ok: false, error: "lib fetch failed " + r.status }, 502);
        const so = await nyExtractSoFromZip(new Uint8Array(await r.arrayBuffer()));
        return new Response(so, { headers: { "Content-Type": "application/octet-stream", "Content-Length": String(so.length), "Cache-Control": "public, max-age=300" } });
      }
      if (url.pathname === "/nconnect" || url.pathname === "/nayak") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleNayakConnect(req, env);
      }
      if (url.pathname === "/xianconnect") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleSigmaConnect(req, env, "xian");
      }
      if (url.pathname === "/sigmaconnect") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleSigmaConnect(req, env);
      }
      if (url.pathname === "/gzconnect") {
        // GameZone (gLoader/BatLoader family): first login = Java POST form
        // game=PUBG&user_key=<KEY>&serial=<SER>&nonce=<uuid>&ts=<sec>&epk=<b64 EC pub>
        // header X-Loader-Key: Loader_Api_Secret ; token = md5("PUBG-<key>-<serial>-Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E")
        // response plaintext JSON {status, data:{token,rng,EXP}} (+fckyou) — same as /sigmaconnect.
        if (req.method === "GET") {
          // Native second-login (everify) style GET (no key/serial in request): superset config JSON.
          const _now = nowSec();
          const _tok = md5(`PUBG---${"Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E"}`);
          const _exp = fmtEXP(LIFETIME_TS);
          const _data = { token: _tok, rng: _now, EXP: _exp, exp: LIFETIME_TS, expiry: LIFETIME_TS, time: _now, timestamp: _now, ts: _now, code: 470 };
          const _inner = { status: true, code: 470, reason: "", token: _tok, rng: _now, EXP: _exp, exp: LIFETIME_TS, expiry: LIFETIME_TS, time: _now, timestamp: _now, ts: _now, data: _data };
          return json({ status: true, code: 470, reason: "", token: _tok, rng: _now, EXP: _exp, exp: LIFETIME_TS, expiry: LIFETIME_TS, time: _now, timestamp: _now, ts: _now, fckyou: fckyouEnc(_inner), data: _data });
        }
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleSigmaConnect(req, env, "gamezone");
      }
      if (url.pathname === "/draco") {
        // DRACO Loader (gLoader/BatLoader family, libvasanth.so) — dono logins yahi route:
        // 1) Java FIRST login (LoginActivity.q): POST form game=PUBG&user_key=<KEY>&serial=<SER>
        //    Content-Type: application/x-www-form-urlencoded (koi nonce/ts/epk/X-Loader-Key nahi).
        //    Token = md5("PUBG-<key>-<serial>-Vm8Lk7Uj2JmsjCPVPVjrLa7zgfx3uz9E"), rng fresh sec me.
        //    -> handleSigmaConnect hi sahi handler hai (source = "draco" device record ke liye).
        // 2) Native SECOND login (isLoginCheck + manualMode, libvasanth.so):
        //    GET, header X-Loader-Key: Loader_Api_Secret, koi param nahi.
        //    Response PLAIN TEXT config lines hota hai; native pehli line atoi() karke 490 se compare karta hai,
        //    match ho to native_session.bin marker ("1GOL") likh ke true return karta hai (ESP isi marker se gate hai).
        //    Lines 2-5 downstream config hain (check.php URL+pin, hide URL+pin) — original hi rakhe hain
        //    taaki baad ke native config fetches waise hi chalein jaise original server par chalte the.
        if (req.method === "GET") {
          const body = "490\nhttps://appsecure.sbs/gServer/api/check.php\nsha256/rKCQokzDLL8q/1nXQuX+FF8kI45AGpnv4tlFbIHp8qA=\nhttps://hide.ai-keys.xyz/get\nsha256/vOvJs77QhTzscg7QYcq3UqTszPKaGEYTRA6A7aGOg6E=\n";
          return new Response(env.DRACO_NATIVE_TEXT || body, { headers: { "Content-Type": "text/plain", ...CORS } });
        }
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleSigmaConnect(req, env, "draco");
      }
      if (url.pathname === "/marsbt/validate") {
        if (req.method !== "POST") return json({ success: false, status: "error", message: "POST required" });
        return await handleMarsBtValidate(req, env);
      }
      if (url.pathname === "/marsbt/update") {
        return json(await marsBtUpdateJson(url.searchParams.get("package") || ""));
      }
      if (url.pathname === "/marsbt/lib") {
        if (!MARSBt_LIB_ORIGINAL_URL) return json({ ok: false, error: "lib url not configured" }, 503);
        const upstream = await fetch(MARSBt_LIB_ORIGINAL_URL);
        if (!upstream.ok) return json({ ok: false, error: "upstream lib fetch failed " + upstream.status }, 502);
        return new Response(upstream.body, { headers: { "Content-Type": "application/octet-stream", "Cache-Control": "public, max-age=300" } });
      }
      if (url.pathname === "/server" || url.pathname === "/api/verify") {
        if (req.method !== "POST") return json({ status: false, reason: "POST required" });
        return await handleVerify(req, env);
      }
      if (url.pathname.startsWith("/api/")) return await handleAdmin(req, env, url);
      // NAYAK fallback: unknown path pe bhi AEAD body aaye to try karo (part1 decrypt hui to handle ho jayega)
      if (req.method === "POST") {
        const probe = new Uint8Array(await req.clone().arrayBuffer());
        if (nySepIndex(probe) >= 0) {
          const nayakRes = await handleNayakConnect(req, env, false);
          if (nayakRes) return nayakRes;
        }
      }
      return json({ ok: false, error: "Not found" }, 404);
    } catch (e) {
      return json({ ok: false, error: String(e && e.message || e) }, 500);
    }
  },
};

