# JMR LiftPro — website Pro payments (Razorpay) — v3.0.4

**Status: built, tested, NOT deployed, switched OFF.** Nothing here runs until the steps below are done (after Razorpay KYC, Feb 2027).
Without its secrets the Worker answers `503 not_configured` to everything, and the app hides all website-pay UI while
`LIFTPRO.webPay.enabled` is `false` (index.html).

## How it works
1. The buyer signs in with Google (Firebase Auth — the same project as cloud sync; it does **not** need `?cloudbeta=1`).
2. App → `POST /pay/create-order` with the Firebase ID token. The Worker verifies the token (RS256, Google securetoken keys,
   `aud`/`iss` = project id, expiry) and creates a Razorpay order: ₹1,999 (`199900` paise), `INR`, receipt, `notes.uid`.
3. Razorpay Checkout (checkout.razorpay.com) takes the payment.
4. App → `POST /pay/verify` with `razorpay_order_id`, `razorpay_payment_id`, `razorpay_signature`. The Worker checks
   `HMAC_SHA256(order_id|payment_id, KEY_SECRET)`, confirms the order belongs to that uid and the amount, captures an
   `authorized` payment if needed, then writes the entitlement.
5. Razorpay → `POST /pay/webhook` (`X-Razorpay-Signature` = HMAC of the raw body with the webhook secret):
   `payment.captured` / `order.paid` grant (safety net if the browser closed), `refund.processed` / `payment.refunded`
   (full refunds) and `payment.dispute.lost` revoke. Partial refunds keep Pro. Event ids are logged in `payEvents/{id}`.
6. Entitlement: Firestore `users/{uid}/entitlement/pro`
   `{tier:'pro', source:'razorpay', status, expiry (ms), paymentId, orderId, amount, currency, paymentIds[], refundedIds[], updatedAt}`.
   Written only by this Worker with a service account (Firestore REST + updateTime preconditions). Idempotent per payment id:
   a payment can never add a year twice, a refunded payment can never grant. A new purchase while Pro is active adds 12 months
   to the current expiry. `firestore.rules`: the owner may **read** this doc; no client can create/change/delete it.
7. The app reads that doc when the buyer is signed in and caches it (`jmr_lp_ent_v1`, source `razorpay`) for
   `offlineGraceDays` (14) like Google Play. Pro works on every device where the buyer signs in.
8. Inside the Play / TWA Android app the website-pay button, the "bought on the website" button and the refund-policy link are
   never shown (Play billing policy).

### Why Firestore (not KV / D1)
The app already uses Firebase Auth + Firestore with owner-only rules, so the signed-in client can read its own entitlement directly
(and offline from the SDK cache) — no extra read endpoint, no extra secrets in the app. Firestore gives strongly consistent reads and
preconditioned writes, which the idempotency needs (KV is eventually consistent). It stays on the free Spark plan.

## Setup — February 2027 (owner steps, in order)
1. **Razorpay account**: sign up at razorpay.com as an individual / sole proprietor (Muthuraj J, trading as JMR Lifting Solutions),
   website `https://liftplan.jmrlifting.com`, category Software / SaaS. Razorpay checks that the site shows
   Terms, Privacy, Cancellation & Refund and Contact pages — they are at `/terms.html`, `/privacy.html`, `/refund.html`,
   `/contact.html` (contact details, address, GST status, refund rules and effective date are filled). Complete KYC (PAN, bank account, address proof).
2. **Test mode first** (available right after signup, before KYC): Dashboard → Account & Settings → API Keys → generate
   **Test** keys (`rzp_test_…`). Do every step below with test keys, buy with Razorpay test cards/UPI, then repeat with **Live** keys.
3. **Payment capture**: Account & Settings → Payment capture → **Automatic** (the Worker also captures `authorized` payments).
4. **Service account** (Google Cloud console, project `symbolic-cinema-436909-r4`): IAM & Admin → Service accounts → Create
   `liftpro-pay` → role **Cloud Datastore User** → Keys → Add key → JSON. Keep the file private; delete it after step 6.
5. **Deploy the Firestore rules** in this repo (`firebase deploy --only firestore:rules --project symbolic-cinema-436909-r4`)
   so the owner-read-only entitlement rule is live.
6. **Wrangler secrets** (from `cloudflare/pay/`, never commit them, never paste them in chat):
   ```
   npx wrangler secret put RAZORPAY_KEY_ID           # rzp_test_… then rzp_live_…
   npx wrangler secret put RAZORPAY_KEY_SECRET
   npx wrangler secret put RAZORPAY_WEBHOOK_SECRET   # the secret you type in step 8
   npx wrangler secret put FIREBASE_SERVICE_ACCOUNT  # paste the whole JSON from step 4
   ```
7. **Route + deploy**: uncomment the `routes` block in `wrangler.toml` (`liftplan.jmrlifting.com/pay/*`), then `npx wrangler deploy`.
   Check: `curl -s -X POST https://liftplan.jmrlifting.com/pay/create-order` → `{"error":"sign_in_required"}` (401).
8. **Webhook**: Razorpay Dashboard → Account & Settings → Webhooks → Add: URL `https://liftplan.jmrlifting.com/pay/webhook`,
   secret = `RAZORPAY_WEBHOOK_SECRET`, events: `payment.captured`, `order.paid`, `refund.processed`, `payment.refunded`,
   `payment.dispute.lost`.
9. **Switch the app on** (index.html, one PR): `LIFTPRO.webPay.enabled = true`, `LIFTPRO.webPay.workerUrl = 'https://liftplan.jmrlifting.com/pay'`,
   and **`LIFTPRO.webBetaPro = false`** in the same change (otherwise "Try Pro free" shows next to "Buy Pro"). Bump the version/cache.
10. Live check: buy with a test card on test keys → Pro appears on phone and computer after Google sign-in → refund it in the
    Razorpay dashboard → Pro is removed (webhook). Then swap the secrets to live keys and repeat with a real ₹1,999 payment + refund.

## Secrets (placeholders — set with `wrangler secret put`, never in files)
| Name | Value |
|---|---|
| `RAZORPAY_KEY_ID` | `[rzp_test_… / rzp_live_… from Razorpay → API Keys]` |
| `RAZORPAY_KEY_SECRET` | `[shown once when the key is generated]` |
| `RAZORPAY_WEBHOOK_SECRET` | `[a long random string you choose in Razorpay → Webhooks]` |
| `FIREBASE_SERVICE_ACCOUNT` | `[the service-account JSON from step 4]` |

Plain vars in `wrangler.toml`: `FIREBASE_PROJECT_ID`, `ALLOWED_ORIGINS`.

## Tests
`node /workspace/liftplan-pro-work/webpay/test-pay-worker.mjs` (mocked Google keys, Razorpay and Firestore REST; no network).
