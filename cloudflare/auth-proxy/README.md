# LiftPlan sign-in proxy (Cloudflare Worker) — v3.0.1

Fixes "Google says signed in but the app still shows Sign in" on browsers that partition third-party storage.
The app (index.html) detects this proxy at runtime (response header `x-liftplan-auth-proxy` on `/__/auth/handler` of its own domain). Without the proxy it keeps using the Firebase default domain and shows a clear message if the result never arrives.

## Owner steps (in this order — nothing here is done yet)
1. **Google Cloud console** → project `symbolic-cinema-436909-r4` → APIs & Services → Credentials → OAuth 2.0 client "Web client (auto created by Google Service)":
   - Authorized JavaScript origins: add `https://liftplan.jmrlifting.com`
   - Authorized redirect URIs: add `https://liftplan.jmrlifting.com/__/auth/handler` (keep the existing firebaseapp.com one)
   - Save (can take a few minutes).
2. **Deploy the Worker** on the `jmrlifting.com` Cloudflare zone with the single route `liftplan.jmrlifting.com/__/auth/*` (this folder; `npx wrangler deploy`, or Cloudflare dashboard → Workers → create from worker.js → add the route).
3. Check: `curl -sI https://liftplan.jmrlifting.com/__/auth/handler` must return 200 with header `x-liftplan-auth-proxy: 1` (GitHub Pages alone returns 404).
4. Reload the app with `?cloudbeta=1` → Account → "Sign-in route: this site (liftplan.jmrlifting.com)" → Sign in with Google.

Firebase Authentication → Authorized domains already contains `liftplan.jmrlifting.com`.
