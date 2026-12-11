# Smart Police Station Management & Monitoring System
Cloudflare-native full-stack app: **Worker (API) + D1 (SQL database) + R2 (secure file storage) + static frontend**. All demo data is fictional.

## Deploy (one time, ~5 minutes)
```bash
npm install
npx wrangler login
npx wrangler d1 create tnpolice-db          # copy the database_id into wrangler.toml (replace REPLACE_WITH_D1_ID)
npx wrangler r2 bucket create tnpolice-docs
npx wrangler secret put SECRET_KEY           # paste a long random string (openssl rand -hex 32)
npx wrangler d1 migrations apply DB --remote # schema + fictional demo data
npx wrangler deploy
```
**Via GitHub:** push to GitHub, add repo secrets `CLOUDFLARE_API_TOKEN` (Workers, D1, R2 edit), `CLOUDFLARE_ACCOUNT_ID`, `D1_DATABASE_ID`; every push to `main` migrates and deploys. Still run the `secret put SECRET_KEY` and bucket-create steps once.
**Go live with real data:** delete `migrations/0002_seed.sql` before the first migration, then create users from Settings (log in with a seeded admin first, or insert one admin yourself).

## Run in VS Code (quickest start)
1. Install **Node.js 20+** and open this folder in VS Code (`File > Open Folder`).
2. Open the terminal (Ctrl+`) and run: `npm install`
3. Run: `npm run dev` (or press **Ctrl+Shift+B** and choose *Run app*). It creates `.dev.vars`, builds the local database with demo data, and starts the server.
4. Open **http://localhost:8787** and sign in with `admin / Admin@123`.
5. In a second terminal run `npm test` for the 35 integration checks. `npm run db:reset` wipes local data.
Everything runs locally; no Cloudflare account is needed until you deploy.

## Local development
```bash
npm run dev            # migrates local D1 and serves http://localhost:8787
npm test               # integration tests (35 checks) against the running dev server
```
Demo logins (change immediately): admin/Admin@123, district/District@123, sho/Sho@123, officer/Officer@123, records/Records@123.

## Features
Dashboards with district/station filters, 30-second refresh and sync time · CRUD for stations, personnel, leave/transfer/promotion history, FIRs, cases, investigation updates, missing persons, documents · search, status and date filters, pagination · global search · document upload (PDF/DOCX/JPG/PNG, 10 MB, content-checked) with version history, access logging, archive flag · missing-record workflow (report → Pending Verification → SHO/admin verifies: Confirmed Missing / Located / Restored / Closed; nothing is auto-marked missing) · notifications · station-wise reports with Excel (.xls) and PDF (print) export · audit log · user/role management · password change.

## Security
RBAC with station/district scoping enforced server-side · PBKDF2 passwords · signed 8 h tokens + 15 min idle logout · login lockout · AES-GCM encryption of sensitive fields (complainant, accused, last location, complaint, personnel phone; phone masked for officers) · parameterised SQL · upload type + magic-byte checks · private R2 bucket, downloads only via authenticated API · security headers.
**Backups:** `npx wrangler d1 export tnpolice-db --remote --output backup.sql` (also D1 Time Travel). **Retention:** use the document `archived` flag; schedule exports.

## API (Bearer token from POST /api/login)
`/api/login /dashboard /meta /lookups /search /notifications /audit /users /password`
Per resource `stations personnel history firs cases updates missing documents`: `GET ?page&q&status&from&to&district&station` · `POST` · `PUT /:id` · `DELETE /:id` (admins).
Documents: `PUT /documents/:id/file` (header X-File-Name) · `GET /documents/:id/file?v=` · `GET /documents/:id/versions` · `POST /documents/:id/track {status,note}`
