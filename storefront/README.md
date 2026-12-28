# DigiHub — Digital Products Storefront

A standalone landing page, checkout flow, email license delivery backend, and admin console for selling **DigiTrack 2027**, educational courses, and future digital products.

## Run Locally

```powershell
cd d:\2027-base\storefront
node server.js
```

Open:
- **Storefront:** http://localhost:4000
- **Admin Panel:** http://localhost:4000/admin (default password: `admin2027`)

## Environment Variables (for Render / Production)

- `PORT` — set automatically by Render
- `STORE_ADMIN_PASSWORD` — strong password for `/admin`
- `RESEND_API_KEY` — optional [Resend](https://resend.com) API key to send real license-key emails
- `EMAIL_FROM` — verified sender address (e.g. `DigiHub <noreply@yourdomain.com>`)

## Next Steps for Live Payments

1. Connect **Razorpay** or **Stripe** inside `/api/orders/checkout` in `server.js` so keys are only generated after a verified payment webhook.
2. Connect the storefront directly to DigiTrack's MongoDB `state.licenses` collection (or a shared API) so every newly purchased `AUR-...` key is immediately valid inside DigiTrack (`https://digi-track-sj6l.onrender.com/`).
