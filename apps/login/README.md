# Identity Login

TanStack Start application for interactive login and OAuth consent. The UI is
built with shadcn components (Base UI) from `@unrealshadow/ui-kit` and Tailwind CSS v4.

## Development

```sh
pnpm dev
```

The Vite development server uses an automatically generated self-signed
certificate and is available at `https://localhost:3000`. Accept the
certificate warning in the browser the first time you open it. In development,
the Vite server also accepts the local Identity server's self-signed
certificate; production builds retain normal TLS certificate validation.

## Production transport

`pnpm build` uses the official Nitro Node server adapter and `pnpm start` runs
the generated production server. Production listens on HTTP by default and
requires the upstream proxy to report `X-Forwarded-Proto: https` or
`Forwarded: proto=https`; liveness and readiness probes are exempt. Set both
`NITRO_SSL_CERT_FILE` and `NITRO_SSL_KEY_FILE` to make the production process
terminate TLS itself; `production-server.mjs` reads those files into
`NITRO_SSL_CERT`/`NITRO_SSL_KEY`, so either variable pair works. Providing only
one file is a startup error. Terminating TLS in the process relaxes the
upstream-protocol requirement: `production-server.mjs` sets
`IDENTITY_REQUIRE_UPSTREAM_HTTPS=false` unless a deployment overrides it
explicitly.

Identity and Login public addresses come from database settings returned by the
authenticated runtime-configuration API. Production does not read public-address
environment variables. Browser authorization uses the installed issuer;
pod-to-pod calls still use private backchannel endpoints. Before installation,
Login serves `/install` using only its internal workload connection. The form
records issuer, Login and Console addresses. Enter the Console HTTPS origin
without a path; Identity adds `/console` and saves the resulting base URL.

Server-side Login, consent, token, and GraphQL calls use
`IDENTITY_BACKCHANNEL_API_URL` and `IDENTITY_BACKCHANNEL_GRAPHQL_URL`. Set both
to private Identity Service names. They remain HTTPS by default; a deliberate
private-network HTTP deployment must additionally set
`IDENTITY_BACKCHANNEL_ALLOW_HTTP=true`. Successful Login and consent responses
still send the browser directly to the public OP continuation endpoint. The
Rust JSON API uses
`X-Sessions` and `X-CSRF-Token`; API responses return updated values through
the `sessions` and `csrf_token` JSON fields. The Start server keeps the session
list in its own secure, HttpOnly first-party cookie and translates it to the API
header.

Installation and runtime configuration use the separate internal Identity
listener configured by `IDENTITY_INTERNAL_API_URL` (default
`https://localhost:5151`). Every internal call is authenticated with the Login
workload credential: the file from `IDENTITY_WORKLOAD_TOKEN_FILE` (or the
inline `IDENTITY_WORKLOAD_TOKEN` for development), which must match Identity's
`internal.workloads.login` configuration. Do not expose that listener through
the public ingress.

The internal API also remains HTTPS by default. A private-network HTTP
deployment must set `IDENTITY_INTERNAL_API_ALLOW_HTTP=true`; an HTTP URL without
that explicit opt-in is rejected.

Configure the Identity runtime settings to point to the development server:

- Login URL: `https://localhost:3000/login`
- Consent URL: `https://localhost:3000/consent`

The same application also hosts the account and session management UI under
`/account`; `/` redirects to `/account/profile`. Installation creates its
confidential OIDC client automatically. Identity
returns the current OAuth client generation over the internal
runtime-configuration API; the BFF keeps the snapshot in memory only and
refreshes it on demand. No client credential file is written or persisted.

The cookie sealing key is static and deployer-provided:
`IDENTITY_LOGIN_SESSION_SECRET` (at least 32 random bytes) must be identical
across every replica — it only encrypts the session cookies, it is never
rotated. Production and Kubernetes deployments inject
`IDENTITY_INTERNAL_API_URL`, `IDENTITY_WORKLOAD_TOKEN_FILE` (projected
ServiceAccount token or a mounted static token),
and `IDENTITY_LOGIN_SESSION_SECRET`. These values
are server-only and are never included in browser JavaScript.

The health endpoints `/health/live` and `/health/ready` report process
liveness and application readiness. An uninstalled deployment is ready to
serve the installer; after installation, readiness requires usable runtime
configuration (a secret within 30 minutes of expiry reports unready) so proxies
can stop routing traffic before a rotated generation expires.

When using a custom local hostname, start Vite with `--host`, trust its
self-signed certificate, and configure the same HTTPS origin in Identity.

Password, OTP, recovery-code and consent interactions are native HTML form POSTs. Client JavaScript
intercepts the same forms only to provide enhanced navigation; disabling
JavaScript preserves those login and consent methods. Passkeys use the browser
WebAuthn API and require JavaScript and a secure context.

## Passkeys

Add and remove passkeys under **Account → Security → Multi-factor authentication**.
Users with passkeys can save an account-wide preference for passkeys or their
authenticator app. Passkeys are preferred by default. An authenticator-app
preference selects password followed by OTP for a fresh login; a bound
reauthentication can use OTP directly. Unavailable methods are skipped, and
changing this ordering never removes an authentication requirement. If a user
with passkeys has no OTP credential, the password path still requires passkey
verification rather than granting a password-only session. Registering or deleting
an MFA credential requires recent authentication; accounts with an existing MFA
method (a passkey or TOTP) require AAL2. Saving the ordering preference requires
account-update permission and does not change the accepted authentication factors.
Sign-in offers passkeys only after the username or email has been submitted and
verified, and only for credentials registered to that account. It does not use
conditional mediation or discoverable sign-in on the identifier page. A passkey
with user verification completes AAL2 authentication and can also satisfy
reauthentication; password and OTP remain available.
Credential pages use `/login/password`, `/login/passkey`, `/login/otp` and
`/login/recovery-code`; `login_id` and locale remain query parameters. The route
selects the credential type for both rendering and native/enhanced form posts.
The identifier and account-picker entry remains `/login`.
The passkey challenge page starts authentication automatically once focused.
Cancelling leaves the button available for an explicit retry; it does not reopen
the prompt automatically. Switching methods or leaving the page cancels an
outstanding browser request. The passkey button on the password page stays manual.

Apply the `m20261016_000001_create_authentication_challenge` migration before
serving the updated application. Passkeys use `user_credential` with
`type = 'passkey'`; a partial unique index prevents duplicate credential IDs.
Temporary verification state uses the shared `authentication_challenge` table,
with separate method, purpose, account and login/session bindings. Its storage
contract supports Passkey, SMS OTP and email OTP; SMS/email delivery and OTP
verification are not implemented by this change. OTP state must contain a
protected verifier rather than a plaintext code, and its attempt/retry policy
belongs to the future OTP use case.
Passkey challenges expire after five minutes (or when their owner expires),
remain independent across operations, and are atomically deleted when consumed.
Changing the login stage, resetting its identity or revoking the bound session
invalidates its pending challenges. Writes prune up to 100 expired rows; idle
expired records remain unusable and are removed by later writes or owner deletion.
There are no Passkey-specific tables or challenge columns on login/session.
The relying party ID is the host of the configured `app.login_domain`; the
allowed origin is that exact login origin, including its port. Use a stable
HTTPS login origin: changing its host makes existing passkeys unavailable.

## Observability

Login server-side observability is opt-in and exports OTLP/HTTP JSON to the
collector configured by the deployment. Spans and key events never contain
credentials, cookies, authorization codes, tokens or raw PII.

| Variable | Purpose | Default |
| --- | --- | --- |
| `IDENTITY_LOGIN_OTLP_ENABLE` | Enable OTLP export of spans and key events | `false` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Collector base URL | none (required when enabled) |
| `OTEL_SERVICE_NAME` | `service.name` resource attribute | `identity-login` |
| `IDENTITY_LOGIN_ENVIRONMENT` | `deployment.environment.name` | `NODE_ENV` |
| `IDENTITY_LOGIN_TRACE_SAMPLE_RATIO` | Trace export ratio, `0`-`1` | `1` |
| `IDENTITY_LOGIN_METRICS_ENABLE` | Serve pipeline metrics on `/health/metrics` | `false` |

Coverage:

- every non-probe inbound request gets one `http.server` span; a valid browser
  `traceparent` is recorded as a span link, never as the local parent, because
  browser traffic is untrusted;
- `fetchWithSpan` wraps real outbound calls to Identity with an `http.client`
  span and injects the active W3C context from that client span;
- `token.exchange` runs once per authorization code even when concurrent
  callbacks merge onto a shared promise; waiting callers get a
  `token.exchange.wait` span and a DEBUG line instead of a second exchange;
- key events: `login.callback.result`, `token.exchange.observed` (the observed
  remote result, not Identity's consumption fact), `logout.local.result`,
  `login.runtime_configuration.changed`;
- queues are bounded and drop instead of blocking; drops and export failures
  are visible on `/health/metrics`.
