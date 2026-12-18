# QRBased Sentinel

QRBased Sentinel is a mobile-compatible research prototype for real-time detection and explainable risk assessment of QR payment payloads. It implements the framework described in the study: payload decoding, payment-context validation, redirect analysis, local cyber-threat-intelligence enrichment, IoC matching, and 0-100 risk scoring.

## Local development

Requirements: Node.js 22.13 or newer.

1. Copy `.env.example` to `.env.local`. Add `DATABASE_URL` to use Neon, or remove it to use the local SQLite fallback.
2. Run `npm install`.
3. Run `npm run dev`.
4. Open `http://localhost:3000`. The Next.js app serves its API on the same origin. The standalone local API remains available through `npm run dev:api`.

Without `DATABASE_URL`, the SQLite database is created automatically at `data/qr-sentinel.db`. The `data/` directory is excluded from version control.

## Google Sign-In setup

1. In Google Cloud Console, create or select a project and configure its OAuth consent screen.
2. Create an OAuth 2.0 Client ID with the **Web application** type.
3. Add `http://localhost:3000` under **Authorized JavaScript origins**. Add the production site origin as well when deploying.
4. Put the client ID in `.env.local` for both variables below. A client secret is not required for this Google Identity Services ID-token flow.

   ```env
   NEXT_PUBLIC_GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
   GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
   ```

The browser receives a signed Google credential, and the server verifies its signature, audience, expiry, and verified email before creating a QR Sentinel session. Existing password accounts are not automatically merged by email; users should sign in using the method originally associated with the account.

## Email verification and risky-QR alerts

Password registrations require a one-time email verification link before the account can sign in. Suspicious and malicious scans also queue observed URLs, domains, and IP addresses for administrator review and email the configured test/DICT recipient. Queued indicators remain inactive until an administrator approves them in **Threat intelligence**.

Email delivery supports Resend's HTTPS API or Gmail SMTP. For Resend, add these values to `.env.local` for local testing and to the deployment environment for production:

```env
PUBLIC_APP_URL=http://localhost:3000
RESEND_API_KEY=re_your_api_key
EMAIL_FROM="QRBased Sentinel <notifications@your-verified-domain.example>"
DICT_ALERT_EMAIL=your-test-email@example.com
```

`EMAIL_FROM` must use a sender address on a domain verified in the same Resend account; Resend's `onboarding@resend.dev` test sender cannot deliver to arbitrary new users. `DICT_ALERT_EMAIL` is only the initial fallback. An administrator can change or disable the recipient from **Dashboard → DICT / test alert recipient**. No email credential is stored in the database or exposed in the browser. Registration is rejected unless either Resend or Gmail SMTP is fully configured. If the provider rejects a verification message, registration is rolled back so the user can retry instead of being left with an unusable pending account. Existing pending accounts can request a new link after the provider is configured.

For a free prototype without a custom domain, Gmail SMTP is also supported. Turn on Google 2-Step Verification, create a dedicated App Password, and set `GMAIL_USER` and `GMAIL_APP_PASSWORD` in the deployment. Do not use or store the Gmail account's normal password. When both Gmail and Resend are configured, Resend is used first.

## Running the system again in VS Code

1. Open the `QR Sentinel` folder in Visual Studio Code.
2. Open the integrated terminal by selecting **Terminal > New Terminal**.
3. Confirm that the terminal is inside the project folder. If it is not, run:

   ```powershell
   cd "C:\Users\Diony\Desktop\QR Sentinel"
   ```

4. Start the frontend and backend together:

   ```powershell
   npm run dev
   ```

5. Open `http://localhost:3000` in your browser.

Keep the terminal open while using the system. Press `Ctrl+C` in the terminal to stop it.

You normally only need to run `npm install` during the first setup or after the project dependencies change. If `node_modules` is missing, run:

```powershell
npm install
npm run dev

======credentials=======
username: qradmin
pssword: qradmin123
```

## What the prototype includes

- Mobile camera scanning and QR image upload using the browser Barcode Detection API
- Manual analysis for decoded URLs, deep links, and EMV merchant-presented payloads
- EMV TLV parsing, required-field checks, and CRC-16/CCITT validation
- URL lexical, domain, parameter, URI-scheme, and redirect-chain indicators
- Server-side redirect inspection with private/local network blocking and a five-hop limit
- Neon Postgres IoC store in production, with a local SQLite fallback
- Explainable Safe (0-39), Suspicious (40-69), and Malicious (70-100) results
- Verified-email registration and single-use, 30-minute verification links
- Admin-controlled email reporting for suspicious and malicious QR results
- Pending-review ingestion of risky URLs, domains, and IP addresses into the local threat-intelligence database
- Administrator account lifecycle controls for deactivation, archiving, restoration, and password-confirmed deletion
- Scan history, latency summaries, confusion matrix, accuracy, precision, recall, F1, FPR, and FNR
- Optional expected labels for controlled academic evaluation

## Safety boundary

The application does not authorize or process payments, collect credentials, or automatically open scanned destinations. Use malicious samples only in controlled research conditions. Live redirect checks inspect HTTP response headers only and reject private or local network destinations.

## Vercel and Neon deployment

The Next.js deployment serves both the frontend and `/api/*` routes. Set the pooled Neon connection string as the Production `DATABASE_URL` secret in Vercel. Keep `NEXT_PUBLIC_API_URL` unset so browser requests remain same-origin and session cookies work reliably.

The versioned schema is in `db/migrations/`. Apply the migration files in numeric order, including `004_email_verification_and_alerts.sql` and `005_user_lifecycle.sql` for an existing database. Use a direct Neon connection for migrations; the running Vercel app should use Neon's pooled connection string. Set the Google and email variables in the Vercel Production environment and add the production site origin in Google Cloud Console.

## Validation

- `npm test` runs risk-engine tests.
- `npm run build` creates the production frontend build.
