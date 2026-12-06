/* LiftPlan Pro — Firebase sign-in proxy (Cloudflare Worker). NOT DEPLOYED by the repo; see README.md.
 *
 * Why: Google sign-in hands its result back through https://<authDomain>/__/auth/handler and /__/auth/iframe.
 * The app detects this Worker by the response header x-liftplan-auth-proxy on /__/auth/handler.
 * If authDomain (symbolic-cinema-436909-r4.firebaseapp.com) is a different site from the app (liftplan.jmrlifting.com),
 * Chrome / Safari / Firefox keep that page in partitioned storage and the result is lost.
 * Serving the same paths (/__/auth/*) from liftplan.jmrlifting.com makes everything same-site.
 *
 * Only GET/HEAD (+POST/OPTIONS for the handler) on /__/auth/* are forwarded, to this one Firebase project. Nothing else.
 */
const FIREBASE_HOST = 'symbolic-cinema-436909-r4.firebaseapp.com';
const ALLOWED = /^\/__\/auth\//;

export function rewriteLocation(loc, requestHost) {
  if (!loc) return loc;
  try {
    const u = new URL(loc, 'https://' + FIREBASE_HOST);
    if (u.host === FIREBASE_HOST) { u.host = requestHost; return u.toString(); }
  } catch (e) {}
  return loc;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (!ALLOWED.test(url.pathname)) return new Response('Not found', { status: 404 });
    if (!['GET', 'HEAD', 'POST', 'OPTIONS'].includes(request.method)) return new Response('Method not allowed', { status: 405 });
    const target = new URL(url.pathname + url.search, 'https://' + FIREBASE_HOST);
    const headers = new Headers(request.headers);
    headers.delete('cookie');
    headers.delete('host');
    const resp = await fetch(target.toString(), {
      method: request.method,
      headers,
      body: request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body,
      redirect: 'manual',
    });
    const out = new Response(resp.body, resp);
    const loc = resp.headers.get('location');
    if (loc) out.headers.set('location', rewriteLocation(loc, url.host));
    out.headers.delete('set-cookie');
    out.headers.set('x-liftplan-auth-proxy', '1');
    return out;
  },
};
