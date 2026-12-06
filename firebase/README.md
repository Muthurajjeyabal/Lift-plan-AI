# Firebase (v3.0 cloud sync) — not deployed yet

The app works with **no** Firebase project: `FIREBASE_CONFIG = null` in `index.html` hides all cloud UI (v2.9 behaviour).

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
