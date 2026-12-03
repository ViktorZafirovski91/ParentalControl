# Family Safety parent dashboard

Angular (v22) standalone app for parents. Slice D1 contains registration, sign-in and mandatory TOTP enrollment
with one-time recovery codes. Monitoring screens come later (brief 07). Design decisions are in
`docs/decisions/ADR-0006-dashboard-foundation-and-auth-client.md`.

## Prerequisites

- Node.js 22 LTS or newer (tested with Node 26.7, npm 11.19).
- The backend API from `../backend`, running locally with PostgreSQL (see below).

## Commands

| Command | What it does |
|---|---|
| `npm ci` | Install the exact locked dependencies |
| `npm start` | Dev server on http://localhost:4200, proxying `/api` to the backend |
| `npm start -- --port 4311` | Same, on another port if 4200 is taken |
| `npm run build` | Production build into `dist/dashboard/browser` |
| `npm test` | Unit tests (Vitest via `ng test`), watch mode |
| `npx ng test --watch=false` | Unit tests once (CI) |
| `npm run lint` | ESLint (angular-eslint, including template accessibility rules) |

## Backend URL and the dev proxy

The dashboard calls the API on its **own origin** (`/api/...`). In development the Angular dev server proxies
`/api` to the backend, configured in `proxy.conf.json`:

- Backend: `http://localhost:5153` (the `http` launch profile in
  `backend/src/FamilySafety.Api/Properties/launchSettings.json`).
- Start it with `dotnet run --launch-profile http` from `backend/src/FamilySafety.Api`. Use the `http` profile:
  the `https` profile redirects to https://localhost:7159, which the proxy does not follow.

Why the API must be on the same origin: the refresh token is an HttpOnly cookie `__Secure-fs_rt`
(`Secure; SameSite=Strict; Path=/api/auth`, ADR-0001). Through the proxy the browser sees it as a first-party
cookie of the dashboard origin. Chrome and Firefox accept `Secure` cookies on `http://localhost`. If a browser
does not, run `npx ng serve --ssl` (self-signed certificate) and keep the proxy as it is.

### Running the backend locally

1. `docker compose up -d` in `backend/` (PostgreSQL 17, dev-only credentials).
2. `dotnet tool restore` and `dotnet ef database update --project src/FamilySafety.Api` in `backend/`.
3. Provide a JWT signing key outside source control, for example with user-secrets
   (`Auth:Jwt:SigningKeys:0:KeyId`, `...:Secret` from `openssl rand -base64 48`, `...:Active=true`), or with
   the equivalent `Auth__Jwt__SigningKeys__0__*` environment variables in your shell.
4. `dotnet run --launch-profile http` in `backend/src/FamilySafety.Api`.

## Security rules this app follows

- The access token is held **in memory only** (a signal in `AuthSession`). Never localStorage,
  sessionStorage, IndexedDB or a cookie set by JavaScript (the same holds for every secret and all account data). A reload gets a new token through the refresh cookie.
- Every `/api/auth/*` request carries `X-Requested-With: fs-dashboard` (CSRF header, ADR-0001 M4).
- No `console` output of responses, tokens, secrets or codes. ESLint enforces `no-console`. The global
  `ErrorHandler` prints only the HTTP status and the problem code (only if it matches `^[a-z_]{1,64}$`,
  otherwise `other`).
- The TOTP QR code is drawn in the browser from `otpauthUri` (`qrcode-generator`). No external QR service.
- Recovery codes are shown once, held only in the enrollment component, and never stored.
- A temporary failure (offline, 429, 5xx, 503 `service_busy`) never signs the parent out. Only a terminal answer
  from the server ends the session (ADR-0006, "Refresh strategy").
- Sign-out always clears local state. Only a sign-out the server confirmed says "You have signed out";
  otherwise the sign-in page says the sign-out could not be confirmed and offers "Try signing out again".
  An unconfirmed sign-out sets the only Web Storage entry the app writes, `localStorage` `fs.signout-pending`
  = `"1"` (no account data, no token). While it is set, start-up retries the sign-out instead of refreshing, and
  open tabs retry on the `online` event (ADR-0006, "Sign-out").

## Content Security Policy and security headers

The dev server sends the headers below (see `angular.json` → `serve.options.headers`), including Trusted Types.
The app has been checked to run cleanly under them in Chrome (no CSP or Trusted Types violations on any D1
screen, development and production builds). `frame-ancestors` and Trusted Types work only as HTTP headers,
not in a `<meta>` tag.

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
  img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self';
  form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script';
  trusted-types angular angular#bundler
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

### Production

The web server or reverse proxy that serves `dist/dashboard/browser` (on the same origin as `/api`) must send
all of the headers above, and in addition:

| Header | Where | Why |
|---|---|---|
| `Strict-Transport-Security: max-age=31536000` | every response of the SPA origin | HTTPS only, also for the dashboard pages, not just the API. No `includeSubDomains` or preload until ADR-0005 open question 2 (host names, HSTS scope) is decided |
| `Cache-Control: no-store` | `index.html` (and any unhashed entry file) | a fixed release or a changed CSP is never served from a stale cache |
| `Cache-Control: public, max-age=31536000, immutable` | hashed `*.js` / `*.css` files | they never change under the same name |

`style-src 'unsafe-inline'` is needed for Angular's component styles. Scripts stay strict: the production build
emits no inline scripts or event handlers (critical-CSS inlining is turned off for that reason).
