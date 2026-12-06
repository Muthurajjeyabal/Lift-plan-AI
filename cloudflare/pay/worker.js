/* JMR LiftPro — website Pro payments (Razorpay) Cloudflare Worker.  v3.0.4
 * NOT DEPLOYED by the repo. It ships switched OFF: without the wrangler secrets every endpoint answers 503.
 * See README.md for the February setup (Razorpay KYC, keys, webhook, wrangler secrets).
 *
 *   POST /create-order  Authorization: Bearer <Firebase ID token>      → Razorpay order for ₹1,999 (notes.uid = signed-in uid)
 *   POST /verify        Authorization: Bearer <Firebase ID token>      → checks the Checkout HMAC signature, confirms the order/payment
 *                       body {razorpay_order_id, razorpay_payment_id, razorpay_signature}   with Razorpay, then writes the entitlement
 *   POST /webhook       X-Razorpay-Signature                           → payment.captured / order.paid grant, refunds / lost disputes revoke
 *
 * The entitlement lives in Firestore users/{uid}/entitlement/pro and is written ONLY here, with a Google service account through the
 * Firestore REST API (service accounts bypass security rules). firestore.rules let the owner READ that doc and nobody write it.
 * Every write is idempotent per Razorpay payment id (paymentIds / refundedIds) and uses an updateTime precondition, so /verify and the
 * webhook can both arrive (in any order, any number of times) without granting a year twice.
 * Paths may be prefixed with /pay (route liftplan.jmrlifting.com/pay/*). Secrets are never logged or returned. */

export const PRODUCT = { id: 'liftpro_pro_yearly', amount: 199900, currency: 'INR', name: 'JMR LiftPro', description: 'Pro — 12 months' };
export const YEAR_MS = 365 * 86400000;
const RZP_API = 'https://api.razorpay.com/v1';
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const FS_SCOPE = 'https://www.googleapis.com/auth/datastore';
const enc = new TextEncoder();

/* ---------------- small crypto helpers ---------------- */
export function b64urlToBytes(s) { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const bin = atob(s); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; }
export function bytesToB64url(b) { let s = ''; const u = new Uint8Array(b); for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join('');
export async function hmacHex(secret, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
export function safeEqual(a, b) { a = String(a || ''); b = String(b || ''); if (a.length !== b.length || !a.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
export async function checkoutSignatureOk(orderId, paymentId, signature, keySecret) { return safeEqual(await hmacHex(keySecret, orderId + '|' + paymentId), String(signature || '').toLowerCase()); }
export async function webhookSignatureOk(rawBody, signature, webhookSecret) { return safeEqual(await hmacHex(webhookSecret, rawBody), String(signature || '').toLowerCase()); }
async function sha256Hex(s) { return hex(await crypto.subtle.digest('SHA-256', enc.encode(s))); }

/* ---------------- Firebase ID token (RS256, Google securetoken keys) ---------------- */
let jwksCache = { keys: null, until: 0 };
export function _resetCaches() { jwksCache = { keys: null, until: 0 }; saTokenCache = { token: null, until: 0, email: '' }; }
async function getJwks(now) {
  if (jwksCache.keys && now < jwksCache.until) return jwksCache.keys;
  const r = await fetch(JWKS_URL);
  if (!r.ok) throw new HttpError(503, 'token_keys_unavailable');
  const j = await r.json();
  const m = /max-age=(\d+)/.exec(r.headers.get('cache-control') || '');
  jwksCache = { keys: j.keys || [], until: now + (m ? Number(m[1]) * 1000 : 3600000) };
  return jwksCache.keys;
}
export async function verifyFirebaseIdToken(token, projectId, nowMs = Date.now()) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new HttpError(401, 'bad_token');
  let header, payload;
  try { header = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0]))); payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1]))); }
  catch (e) { throw new HttpError(401, 'bad_token'); }
  if (header.alg !== 'RS256' || !header.kid) throw new HttpError(401, 'bad_token');
  const jwk = (await getJwks(nowMs)).find(k => k.kid === header.kid);
  if (!jwk) throw new HttpError(401, 'bad_token');
  const key = await crypto.subtle.importKey('jwk', { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: 'RS256', ext: true }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]), enc.encode(parts[0] + '.' + parts[1]));
  if (!ok) throw new HttpError(401, 'bad_token');
  const now = Math.floor(nowMs / 1000);
  if (payload.aud !== projectId || payload.iss !== 'https://securetoken.google.com/' + projectId) throw new HttpError(401, 'bad_token');
  if (!(payload.exp > now) || !(payload.iat <= now + 300) || !(payload.auth_time <= now + 300)) throw new HttpError(401, 'token_expired');
  if (typeof payload.sub !== 'string' || !payload.sub.length || payload.sub.length > 128) throw new HttpError(401, 'bad_token');
  return { uid: payload.sub, email: payload.email || '', name: payload.name || '' };
}

/* ---------------- Google service account → OAuth token for Firestore REST ---------------- */
let saTokenCache = { token: null, until: 0, email: '' };
function pemToPkcs8(pem) { const b = String(pem).replace(/-----[^-]+-----/g, '').replace(/\\n/g, '').replace(/\s+/g, ''); return b64urlToBytes(b.replace(/\+/g, '-').replace(/\//g, '_')); }
async function saAccessToken(sa, nowMs) {
  if (saTokenCache.token && saTokenCache.email === sa.client_email && nowMs < saTokenCache.until) return saTokenCache.token;
  const iat = Math.floor(nowMs / 1000);
  const h = bytesToB64url(enc.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const p = bytesToB64url(enc.encode(JSON.stringify({ iss: sa.client_email, scope: FS_SCOPE, aud: TOKEN_URL, iat, exp: iat + 3600 })));
  const key = await crypto.subtle.importKey('pkcs8', pemToPkcs8(sa.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = bytesToB64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(h + '.' + p)));
  const r = await fetch(TOKEN_URL, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + h + '.' + p + '.' + sig });
  if (!r.ok) throw new HttpError(503, 'store_auth_failed');
  const j = await r.json();
  saTokenCache = { token: j.access_token, until: nowMs + Math.max(60, (j.expires_in || 3600) - 120) * 1000, email: sa.client_email };
  return saTokenCache.token;
}

/* ---------------- Firestore REST (typed values) ---------------- */
export function toFs(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (typeof v === 'string') return { stringValue: v };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(toFs) } };
  if (typeof v === 'object') return { mapValue: { fields: Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toFs(x)])) } };
  return { stringValue: String(v) };
}
export function fromFs(f) {
  if (!f) return null;
  if ('integerValue' in f) return Number(f.integerValue);
  if ('doubleValue' in f) return Number(f.doubleValue);
  if ('stringValue' in f) return f.stringValue;
  if ('booleanValue' in f) return f.booleanValue;
  if ('nullValue' in f) return null;
  if ('timestampValue' in f) return Date.parse(f.timestampValue);
  if ('arrayValue' in f) return (f.arrayValue.values || []).map(fromFs);
  if ('mapValue' in f) return Object.fromEntries(Object.entries(f.mapValue.fields || {}).map(([k, x]) => [k, fromFs(x)]));
  return null;
}
function fsBase(env) { return 'https://firestore.googleapis.com/v1/projects/' + env.FIREBASE_PROJECT_ID + '/databases/(default)/documents/'; }
async function fsHeaders(env, ctx) { return { Authorization: 'Bearer ' + await saAccessToken(ctx.sa, ctx.now()), 'Content-Type': 'application/json' }; }
async function fsGet(env, ctx, path) {
  const r = await fetch(fsBase(env) + path, { headers: await fsHeaders(env, ctx) });
  if (r.status === 404) return null;
  if (!r.ok) throw new HttpError(503, 'store_read_failed');
  const j = await r.json();
  return { data: fromFs({ mapValue: { fields: j.fields || {} } }), updateTime: j.updateTime };
}
async function fsWrite(env, ctx, path, data, pre) {   // pre: {updateTime} | {exists:false}; returns false on a precondition conflict
  const q = pre && pre.updateTime ? '?currentDocument.updateTime=' + encodeURIComponent(pre.updateTime) : '?currentDocument.exists=false';
  const r = await fetch(fsBase(env) + path + q, { method: 'PATCH', headers: await fsHeaders(env, ctx), body: JSON.stringify({ fields: toFs(data).mapValue.fields }) });
  if (r.ok) return true;
  if (r.status === 409 || r.status === 400 || r.status === 412) { let t = ''; try { t = JSON.stringify(await r.json()); } catch (e) {} if (/FAILED_PRECONDITION|ALREADY_EXISTS|ABORTED|NOT_FOUND/.test(t) || r.status === 409) return false; }
  throw new HttpError(503, 'store_write_failed');
}
const entPath = uid => 'users/' + encodeURIComponent(uid) + '/entitlement/pro';

/* ---------------- entitlement logic (idempotent per payment id) ---------------- */
export async function grantPayment(env, ctx, g) {
  for (let attempt = 0; attempt < 5; attempt++) {
    const now = ctx.now();
    const cur = await fsGet(env, ctx, entPath(g.uid));
    const d = cur ? cur.data : {};
    const paid = Array.isArray(d.paymentIds) ? d.paymentIds : [], refunded = Array.isArray(d.refundedIds) ? d.refundedIds : [];
    if (paid.includes(g.paymentId) || refunded.includes(g.paymentId)) return { changed: false, ent: d };
    const base = (d.tier === 'pro' && Number(d.expiry) > now) ? Number(d.expiry) : now;
    const next = { tier: 'pro', source: 'razorpay', status: 'active', uid: g.uid, expiry: base + YEAR_MS, paymentId: g.paymentId, orderId: g.orderId || '',
      amount: g.amount, currency: g.currency, product: PRODUCT.id, paymentIds: paid.concat(g.paymentId), refundedIds: refunded, via: g.via, updatedAt: now };
    if (await fsWrite(env, ctx, entPath(g.uid), next, cur ? { updateTime: cur.updateTime } : null)) return { changed: true, ent: next };
  }
  throw new HttpError(503, 'store_busy');
}
export async function revokePayment(env, ctx, g) {
  for (let attempt = 0; attempt < 5; attempt++) {
    const now = ctx.now();
    const cur = await fsGet(env, ctx, entPath(g.uid));
    const d = cur ? cur.data : { tier: 'free', source: 'razorpay', uid: g.uid, paymentIds: [], refundedIds: [] };
    const paid = Array.isArray(d.paymentIds) ? d.paymentIds : [], refunded = Array.isArray(d.refundedIds) ? d.refundedIds : [];
    if (refunded.includes(g.paymentId)) return { changed: false, ent: d };
    const next = Object.assign({}, d, { refundedIds: refunded.concat(g.paymentId), updatedAt: now, via: g.via });
    if (paid.includes(g.paymentId)) next.expiry = Number(d.expiry || now) - YEAR_MS;   // take back the year this payment bought
    if (!(Number(next.expiry) > now)) { next.tier = 'free'; next.status = g.reason || 'refunded'; }
    if (await fsWrite(env, ctx, entPath(g.uid), next, cur ? { updateTime: cur.updateTime } : null)) return { changed: true, ent: next };
  }
  throw new HttpError(503, 'store_busy');
}
const publicEnt = e => ({ tier: e.tier, source: e.source, expiry: e.expiry, paymentId: e.paymentId, status: e.status });

/* ---------------- Razorpay REST ---------------- */
async function rzp(env, method, path, body) {
  const r = await fetch(RZP_API + path, { method, headers: { Authorization: 'Basic ' + btoa(env.RAZORPAY_KEY_ID + ':' + env.RAZORPAY_KEY_SECRET), 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) throw new HttpError(r.status === 404 ? 400 : 502, 'razorpay_' + (r.status === 404 ? 'not_found' : 'error'));
  return r.json();
}
async function uidForPayment(env, p) {
  if (p && p.notes && p.notes.uid) return String(p.notes.uid);
  if (p && p.order_id) { const o = await rzp(env, 'GET', '/orders/' + encodeURIComponent(p.order_id)); if (o.notes && o.notes.uid) return String(o.notes.uid); }
  return '';
}
const amountOk = (amount, currency) => Number(amount) >= PRODUCT.amount && currency === PRODUCT.currency;

/* ---------------- HTTP plumbing ---------------- */
export class HttpError extends Error { constructor(status, code) { super(code); this.status = status; this.code = code; } }
function corsHeaders(req, env) {
  const origin = req.headers.get('Origin') || '';
  const allowed = String(env.ALLOWED_ORIGINS || 'https://liftplan.jmrlifting.com').split(',').map(s => s.trim()).filter(Boolean);
  return allowed.includes(origin) ? { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Max-Age': '600', Vary: 'Origin' } : { Vary: 'Origin' };
}
const json = (obj, status, extra) => new Response(JSON.stringify(obj), { status: status || 200, headers: Object.assign({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, extra || {}) });
export function configured(env) { return !!(env.RAZORPAY_KEY_ID && env.RAZORPAY_KEY_SECRET && env.RAZORPAY_WEBHOOK_SECRET && env.FIREBASE_SERVICE_ACCOUNT && env.FIREBASE_PROJECT_ID); }
function makeCtx(env) {
  let sa; try { sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT); } catch (e) { throw new HttpError(503, 'not_configured'); }
  if (!sa.client_email || !sa.private_key) throw new HttpError(503, 'not_configured');
  return { sa, now: () => (env.__NOW ? env.__NOW() : Date.now()) };
}
async function authUid(req, env, ctx) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.get('Authorization') || '');
  if (!m) throw new HttpError(401, 'sign_in_required');
  return verifyFirebaseIdToken(m[1].trim(), env.FIREBASE_PROJECT_ID, ctx.now());
}

async function createOrder(req, env, ctx) {
  const u = await authUid(req, env, ctx);
  const receipt = ('lp_' + u.uid.replace(/[^A-Za-z0-9]/g, '').slice(0, 20) + '_' + ctx.now().toString(36)).slice(0, 40);
  const o = await rzp(env, 'POST', '/orders', { amount: PRODUCT.amount, currency: PRODUCT.currency, receipt, notes: { uid: u.uid, product: PRODUCT.id } });
  return { orderId: o.id, amount: o.amount, currency: o.currency, keyId: env.RAZORPAY_KEY_ID, name: PRODUCT.name, description: PRODUCT.description };
}
async function verify(req, env, ctx) {
  const u = await authUid(req, env, ctx);
  let b; try { b = await req.json(); } catch (e) { throw new HttpError(400, 'bad_request'); }
  const orderId = String(b.razorpay_order_id || ''), paymentId = String(b.razorpay_payment_id || ''), sig = String(b.razorpay_signature || '');
  if (!/^order_[A-Za-z0-9]{6,40}$/.test(orderId) || !/^pay_[A-Za-z0-9]{6,40}$/.test(paymentId) || !/^[0-9a-fA-F]{64}$/.test(sig)) throw new HttpError(400, 'bad_request');
  if (!(await checkoutSignatureOk(orderId, paymentId, sig, env.RAZORPAY_KEY_SECRET))) throw new HttpError(400, 'bad_signature');
  const order = await rzp(env, 'GET', '/orders/' + encodeURIComponent(orderId));
  if (!order.notes || order.notes.uid !== u.uid) throw new HttpError(403, 'order_not_yours');
  if (!amountOk(order.amount, order.currency)) throw new HttpError(400, 'wrong_amount');
  let p = await rzp(env, 'GET', '/payments/' + encodeURIComponent(paymentId));
  if (p.order_id !== orderId) throw new HttpError(400, 'payment_order_mismatch');
  if (p.status === 'authorized') p = await rzp(env, 'POST', '/payments/' + encodeURIComponent(paymentId) + '/capture', { amount: p.amount, currency: p.currency });
  if (p.status !== 'captured') throw new HttpError(409, 'not_paid');
  const r = await grantPayment(env, ctx, { uid: u.uid, paymentId, orderId, amount: p.amount, currency: p.currency, via: 'verify' });
  return { ok: true, changed: r.changed, entitlement: publicEnt(r.ent) };
}
async function webhook(req, env, ctx) {
  const raw = await req.text();
  if (!(await webhookSignatureOk(raw, req.headers.get('X-Razorpay-Signature'), env.RAZORPAY_WEBHOOK_SECRET))) throw new HttpError(400, 'bad_signature');
  let ev; try { ev = JSON.parse(raw); } catch (e) { throw new HttpError(400, 'bad_request'); }
  const eid = String(req.headers.get('X-Razorpay-Event-Id') || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 100) || ('h_' + await sha256Hex(raw));
  const evPath = 'payEvents/' + eid;
  if (await fsGet(env, ctx, evPath)) return { ok: true, duplicate: true };
  const P = ev.payload || {}, pay = P.payment && P.payment.entity, ord = P.order && P.order.entity, ref = P.refund && P.refund.entity;
  let action = 'ignored', uid = '', paymentId = '';
  if (ev.event === 'payment.captured' || ev.event === 'order.paid') {
    if (pay && pay.status === 'captured' && amountOk(pay.amount, pay.currency)) {
      paymentId = pay.id; uid = (ord && ord.notes && ord.notes.uid) || await uidForPayment(env, pay);
      if (uid) { await grantPayment(env, ctx, { uid, paymentId, orderId: pay.order_id || (ord && ord.id) || '', amount: pay.amount, currency: pay.currency, via: 'webhook' }); action = 'granted'; }
    }
  } else if (ev.event === 'refund.processed' || ev.event === 'payment.refunded' || ev.event === 'payment.dispute.lost') {
    paymentId = (ref && ref.payment_id) || (pay && pay.id) || (P.dispute && P.dispute.entity && P.dispute.entity.payment_id) || '';
    let p = pay && pay.id === paymentId ? pay : null;
    if (paymentId && !p) p = await rzp(env, 'GET', '/payments/' + encodeURIComponent(paymentId));
    const full = ev.event === 'payment.dispute.lost' || (p && Number(p.amount_refunded || 0) >= Number(p.amount || 1)) || (ref && p && Number(ref.amount) >= Number(p.amount));
    if (p && full) { uid = await uidForPayment(env, p); if (uid) { await revokePayment(env, ctx, { uid, paymentId, via: 'webhook', reason: ev.event === 'payment.dispute.lost' ? 'disputed' : 'refunded' }); action = 'revoked'; } }
    else if (p) action = 'partial_refund_ignored';
  }
  await fsWrite(env, ctx, evPath, { event: String(ev.event || ''), action, uid, paymentId, at: ctx.now() }, null);   // record after processing (processing is idempotent)
  return { ok: true, action };
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/^\/pay(?=\/)/, '');
    const cors = corsHeaders(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    const routes = { '/create-order': createOrder, '/verify': verify, '/webhook': webhook };
    const fn = routes[path];
    if (!fn) return json({ error: 'not_found' }, 404, cors);
    if (req.method !== 'POST') return json({ error: 'method_not_allowed' }, 405, cors);
    if (!configured(env)) return json({ error: 'not_configured' }, 503, cors);   // ships OFF until the wrangler secrets exist
    try {
      const ctx = makeCtx(env);
      return json(await fn(req, env, ctx), 200, path === '/webhook' ? {} : cors);
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (!(e instanceof HttpError)) console.log('pay worker error', path, e && e.name);   // never log bodies, tokens or secrets
      return json({ error: e instanceof HttpError ? e.code : 'internal' }, status, path === '/webhook' ? {} : cors);
    }
  }
};
