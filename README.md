# Mango — music for the feeling

A responsive React + Node.js music-streaming product starter: a listener-first SPA, secure account foundation, an API for stream engagement, and a private-by-path admin API. The initial release is a working product foundation, **not yet a production streaming or payments service**.

## What’s here

- Responsive, multi-page-feeling single-page app with home, search, discovery, library, track rows, and a persistent player.
- Guest browsing and playback controls; account-gated likes/library and listener account creation/sign-in.
- Node/Express API with SQLite persistence, password hashing, short-lived HttpOnly session cookie, JWT issuer/audience checks, request validation, rate limits, security headers, and same-origin write checks.
- Engagement endpoint records qualified listening time and points; tracks only report monetizable when artist verification and monetization are both enabled.
- Admin overview, user, and engagement endpoints at a configurable non-obvious path, each protected by an admin role check. A secret URL is not access control.
- VIP and artist onboarding experiences in the interface, and starter recovery endpoint that does not disclose whether an email is registered.

## Run locally

Requirements: Node.js 20+ and npm.

```bash
cp .env.example .env
npm install
npm run dev
```

Open the Vite URL (usually `http://localhost:5173`). The API is at `http://localhost:3001`; Vite proxies `/api` during development. SQLite creates `mango.db` on first run. For local sign-up, use a unique email and a password of at least 10 characters.

Production build and serve:

```bash
npm run build
NODE_ENV=production JWT_SECRET="$(openssl rand -base64 48)" COOKIE_SECURE=true npm start
```

Set a stable `JWT_SECRET` (32+ random characters), HTTPS, `COOKIE_SECURE=true`, and an appropriate `ADMIN_ROUTE_PATH` before deploying. Do not use the example secret in production. The API intentionally has no public admin-account creation route: bootstrap an administrator through a protected operational process, such as a one-time migration/script after deployment, and audit that process. The admin path conceals endpoints from casual discovery but does not replace authentication or authorization.

## API overview

- `GET /api/health` — health check.
- `POST /api/auth/register` `{name,email,password}` and `POST /api/auth/login` `{email,password}` — creates a listener and starts a session.
- `POST /api/auth/logout`, `GET /api/auth/me` — session lifecycle.
- `POST /api/auth/recovery` `{email}` — privacy-preserving response only; **email delivery and token-based password reset are not implemented yet**.
- `GET /api/tracks` — track catalog.
- `POST /api/engagements` `{trackId,listenedSeconds}` — authenticated engagement record; 30 seconds qualifies in this starter.
- `GET /api/account/summary` — points and qualified stream count.
- `GET /<ADMIN_ROUTE_PATH>/api/overview|users|engagements` — admin-only operations.

Auth state is kept in an HttpOnly, SameSite=Strict cookie. The browser does not store bearer tokens. Write routes reject cross-origin requests in production. If hosting the frontend separately, set `TRUSTED_ORIGIN` to its exact HTTPS origin and configure a deliberate cookie/CSRF strategy before enabling credentials.

## Before commercial launch

This is a product scaffold and sample experience. It does **not** include licensed audio or a streaming/CDN pipeline, real track playback, artist identity verification, artist accounts/portals, email recovery delivery, payment checkout, VIP entitlement processing, gifts, download delivery/DRM, playlists persistence, social sharing service, moderation tooling, complete admin actions, a royalty calculation policy, tax/payment payouts, or legally reviewed terms/privacy documents. UI previews must not be presented as working payments or earnings.

Before launch, add a vetted payment processor and signed webhook verification; a production-grade data store/migrations/backups; email verification, MFA/passkeys and complete recovery flows; CSRF defenses appropriate to deployment; authorization tests and audit logs; artist verification and subscription state backed by trusted provider webhooks; anti-fraud and replay/idempotency controls for engagement; clear royalty rules and statements; storage/CDN rights controls; moderation and abuse reporting; accessibility testing; observability, incident response, and legal review. Do not credit real money based on the sample points counter. Use synthetic/demo audio until rights are cleared.

## Project layout

- `src/` — React SPA and visual system.
- `server/index.js` — Express API, SQLite schema, auth, and guarded routes.
- `vite.config.js` — SPA dev server and API proxy.
