# Firebase (v3.0 cloud sync)

Project: Firebase "JMR LiftPro" = Google Cloud project `symbolic-cinema-436909-r4` (Spark plan, no billing). Web app "LiftPlan Pro web". Google sign-in enabled; authorized domains: liftplan.jmrlifting.com (+ localhost, the *.firebaseapp.com / *.web.app defaults). Firestore (default) Standard, asia-south1; `firestore.rules` deployed. Storage NOT set up.
Cloud UI is hidden unless a phone opens the app once with `?cloudbeta=1` (remembered; `?cloudbeta=0` turns it off).

Without `?cloudbeta=1` (or with `FIREBASE_CONFIG = null`) all cloud UI is hidden (v2.9 behaviour).

Files here:
- `firestore.rules` — owner-only rules for `users/{uid}/...`, size limits, no deletes, deny everything else.
- `storage.rules` — only used when `CLOUD_FLAGS.storage = true` (needs the Blaze plan).
- `firebase.json` — rules paths + local emulator ports (auth 9099, firestore 8080, storage 9199).

Go-live steps (each needs the owner's OK):
1. Create Firebase project (Spark / free plan).
2. Authentication → Sign-in method → enable **Google**.
3. Authentication → Settings → Authorized domains → add `liftplan.jmrlifting.com`.
4. Project settings → add a **Web app** → copy its config into `FIREBASE_CONFIG` in `index.html`.
5. Create the Firestore database (Standard edition), then deploy rules:
   `firebase deploy --only firestore:rules --project <project-id>` (run inside this folder).
6. Storage stays off until the project is on Blaze; then deploy `storage.rules` and set `CLOUD_FLAGS.storage = true`.

Test locally: `firebase emulators:exec --project demo-jmr-liftplan "node test-rules.js"`.

## v3.0.4 — website Pro entitlement (not live yet)
`users/{uid}/entitlement/pro` is written **only** by the payment Worker (`cloudflare/pay/`, service account, Firestore REST). Rules: the signed-in owner may `get` it; every client create/update/delete/list is denied. `payEvents/*` (webhook idempotency log) falls under the deny-all rule. Deploy the rules with `firebase deploy --only firestore:rules` as part of the February setup in `cloudflare/pay/README.md`.
