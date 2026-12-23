# Security

[Documentation index](README.md) · [Authorization model](authorization.md) ·
[Authentication flows](authentication-flows.md) ·
[Login and Passkeys](../apps/login/README.md#passkeys) ·
[Deployment](../deploy/README.md)

Identity provides password protection, multi-factor authentication, session
management, and security auditing. This page describes the controls an operator
or reviewer needs to know about; the full permission model, including effective
permissions, delegation, and credential authority, lives in the
[authorization model](authorization.md).

- [Password policy](#password-policy)
- [Multi-factor authentication](#multi-factor-authentication)
- [Session protection](#session-protection)
- [API authorization](#api-authorization)
- [Security auditing](#security-auditing)
- [Secrets at rest](#secrets-at-rest)
- [Authentication browser windows](#authentication-browser-windows)
- [Post-quantum cryptography](#post-quantum-cryptography)

## Password policy

New passwords, including the initial administrator's password, must contain
15–1024 characters. `auth.password.min_length` (Console: *Minimum password
length*, 15–128, default 15) may raise the minimum but never lower it below 15,
the NIST SP 800-63B §3.1.1.2 minimum for a password that may sign in alone. Weak passwords, passwords resembling account identifiers,
and, when the breach check is enabled, known breached passwords are rejected.
Passwords are stored as salted hashes.

The typed setting `auth.password.breached_check_enabled` defaults to `true`.
When enabled, installation, user creation, and password changes require access
to the breached-password check service; an unavailable check blocks the
operation. Explicitly setting it to `false` skips only that external check;
local password validation and hashing still apply. See the
[deployment guide](../deploy/README.md#password-security-checks) for configuration.

Two authentication settings, both off by default:

- `auth.password.max_age_days` (Console: *Password lifetime*, 0–3650, `0`
  off): a password set longer ago than this must be replaced at the next
  sign-in, after its factors are verified. Sessions already open are not cut
  short.
- `auth.password.history_count` (Console: *Passwords not reused*, 0–24, `0`
  off): a new password may not repeat this many recent passwords, the current
  one included. A replaced hash is kept as an expired `user_credential` row of
  type `password`, which every credential read ignores; only as many as the
  setting needs are kept, and lowering it drops the rest at the next change.

### Administrator credential actions

Each of these re-checks `user.write` for the target inside its
transaction, compares the user `version`, writes its audit record in the same
transaction, and ends every session of the user with its grants. An
administrator cannot reset their own password, clear their own second factors,
or require a password change on their own account through user management;
self-service sign-in methods belong in the account center.

- **Invite** (`createUser` with `sendInvitation`, or `sendUserInvitation`,
  audit `USER_INVITE`) emails a seven-day link with which a user who has no
  password yet sets their own; see
  [Invitations](authentication-flows.md#invitations). It does not end sessions,
  since such a user has none.
- **Reset password** (`resetUserPassword`, audit `USER_PASSWORD_RESET`) stores a
  generated temporary password (16 characters mixing uppercase, lowercase,
  digits, and symbols without look-alikes), returns it once, requires a change
  at the next sign-in, and ends a lockout from failed attempts. An account
  without a password receives one.
- **Require a password change** (`updateUser` with `requiredActions`) adds or
  removes `CHANGE_PASSWORD` without changing the password. `requiredActions`
  is the user's set of actions the next sign-in must complete, stored as one
  JSON array on the user so later policies add an action rather than a column;
  the list replaces the set, and an omitted list keeps it. Any password change
  by the user removes `CHANGE_PASSWORD`. Expiry from `max_age_days` is
  evaluated at sign-in and never stored there.
- **Clear second factors** (`resetUserMfa`, audit `USER_MFA_RESET`) removes the
  authenticator app, recovery codes and passkeys. It is refused while the user
  has no password, so it cannot leave an account without a way to sign in.
- **Revoke sessions** (`revokeUserSessions`, audit `USER_SESSION_REVOKE`) ends
  the listed sessions, or all of them, with the codes and tokens issued from
  them. `User.sessions` lists the active ones for `user.read`.
- **Delete** (`deleteUser`, audit `USER_DELETE`) applies only to a disabled
  user. Credentials, sessions, consents, group memberships and role
  assignments go with it; roles or memberships it granted to others stay with
  no granter recorded. The audit log keeps the history, and the recovery
  protection below still applies.

### Self-registration

Self-registration (`auth.login.registration_enabled`) is off by default. When
it is on, the address is verified before the account exists and the
registration page answers the same for every address; see
[Self-registration](authentication-flows.md#self-registration). A username
that is already taken is reported when the account is created.

### Account enumeration

The setting `auth.login.identifier_enumeration_allowed` controls whether sign-in
may reveal that an entered email or username has no account. Turning it off
sends every identifier to the password step and reports a single
account-or-password error; see
[concealing whether an account exists](authentication-flows.md#concealing-whether-an-account-exists).

### Email delivery

Email is sent through the SMTP server in the `email.delivery` settings
(Console: *Instance › Email*), with STARTTLS, implicit TLS, or no transport
security, and either a username and password or OAuth 2.0 `XOAUTH2`. For
XOAUTH2 the instance obtains access tokens from the configured token endpoint
with a refresh token or client credentials and caches them until shortly before
they expire. The SMTP password, OAuth client secret and refresh token are
never returned by the API and are redacted in the audit log; leaving one empty
when saving keeps the stored value. Someone with `setting.email.write` can send
a test message with the saved settings, and someone with
`setting.email_template.write` a template draft; it is sent at once and its
result shown. Every other message goes through the
outgoing queue described under
[emailed codes and links](authentication-flows.md#emailed-codes-and-links),
which uses the delivery settings in force when it is sent.

Each message kind has one email template (`email.templates`): default content
and optional translations keyed by language tag, each a subject and an HTML
body. A kind uses its built-in template until an operator replaces it. Templates
use Tera syntax; each is rendered with a fresh engine that holds only that
template and no custom functions, values are escaped in the HTML body, and a
template is rendered with sample values before it is saved. The plain-text
alternative of a message is derived from its rendered HTML when it is sent.
The Console shows the rendered draft in a sandboxed frame that cannot run
scripts. Audit records keep each language's subject and a digest of its body.

## Multi-factor authentication

Accounts support TOTP authenticator apps, Passkey/WebAuthn, and single-use recovery
codes. Users can choose their preferred MFA method. A user-verified Passkey can
complete MFA without an additional password or OTP step.

MFA is an authentication-stage invariant: once a flow enters the MFA stage,
presenting the password again does not satisfy it. Assurance (`AAL2`) and
freshness (recent authentication) are separate requirements, and the windows are
measured from the moment the stage completed. Sensitive credential changes
require recent authentication; the exact windows per operation are listed with
the [authentication requirements](authorization.md#authentication-requirements).
See the [Login guide](../apps/login/README.md#passkeys) for enrollment and
recovery setup.

Recovery codes are eight characters from a 32-letter alphabet. Each is stored
under its own salted Argon2id hash (19 MiB, two passes), the password hashing
scheme NIST SP 800-63B §3.1.2.2 requires for look-up secrets below 112 bits; a
sign-in verifies the typed code against the stored set on the blocking pool.

### Security notifications

The account's verified address is emailed a notice when its password is
changed or reset (also by an administrator's reset), a passkey or authenticator app is added or removed, a
recovery code signs it in, or its recovery codes are replaced, as NIST SP
800-63B §4.1.2.1, §4.2 and §4.6 require. The notice names the event and when
it happened, in the account's time zone, and links to account security when
the Login address is configured. Its template is *Security notice*
(`security_notification`), localized like the others.

A notice is queued after the change commits and never decides it: while email
delivery is off, or when the address is not verified, none is sent, and a
notice that cannot be composed or queued is logged as a warning while the
change stands.

## Session protection

Users can review their sessions and sign out individual devices or all other
sessions. Changing a password revokes other sessions, so they can no longer
refresh or finish a pending flow. Sessions are bound to the sign-in they came
from, so signing out does not leave a half-authenticated flow behind.

Interactive tokens carry a `sid` claim naming their session. Revoking the
session makes pending code exchanges fail, stops the session's refresh tokens
from refreshing, and makes its access tokens inactive for UserInfo, GraphQL and
introspection. An API that only verifies the JWT accepts them until they expire;
use the token revocation endpoint when a specific access or refresh token must be
withdrawn. Machine tokens have no session and are withdrawn
through the client credential that issued them.

## API authorization

Every API call must satisfy the same conjunction: a token for the target
resource, an exact client scope assignment, the client's own token scopes, the
user's live effective permissions (or the client's own grants for machine
tokens), and the operation's authentication requirement. Consent approves a
request; it never widens that set. The [authorization model](authorization.md)
documents each step.

The parts most relevant to a security review:

- **Scopes belong to a resource.** Codes are unique within one resource, and the
  same code at another resource grants nothing there. Protocol scopes have no
  API-resource owner and cannot be attached to a role as a business permission.
- **Nothing is authorized by name.** Built-in groups and roles are ordinary RBAC
  definitions identified by a persisted `built_in` marker; no code path checks
  for a preset by display name or key. Intrinsic account and session
  self-service stays available to ordinary authenticated users.
- **Delegation is capped.** Adding permissions, assigning roles, and replacing a
  client's scopes must fit the actor's pre-change effective permissions, or use
  explicit `permission.delegate` with recent AAL2. Enabling a
  previously disabled resource re-checks its exact scopes against the same
  ceiling, so resource write permission alone cannot restore authority the actor
  cannot grant.
- **Recovery is protected.** Every authorization-graph write re-checks, before
  commit, that at least one enabled user with usable credentials still holds the
  complete management permission set. The check is serialized, so concurrent
  withdrawals cannot remove the last recoverable administrator.
- **Permissions are live.** Scope, role, group, resource, and client-scope changes
  apply to issued credentials the next time they are used, without revoking them.
- **Withdrawal is permanent.** Account, sign-in credential, session, and client
  security events revoke issued credentials; enabling the account or client again
  does not revive them. Display edits, metadata edits, and optimistic-lock version
  changes do not invalidate anything.
- **Offline validation has a known gap.** An external API that verifies JWTs
  without introspection sees the claims frozen at issuance, so it must either
  accept that window or introspect for current state.

Client management writes re-check management authority inside their transaction,
lock the client, compare its UUID `version`, and audit the change. Built-in
clients cannot be edited, disabled, or deleted. Secret values are returned once
when issued and are never readable afterwards.

## Security auditing

Identity keeps one append-only `audit` journal with four categories:

| Category | Covers |
|---|---|
| `management` | Users, clients, roles, groups, scopes, API resources, keys, and instance settings |
| `account` | A person's own profile, identifiers, password, authenticator app, recovery codes, and passkeys |
| `sign_in` | Sign-in results, sign-ins to a client with an existing session, rejected client credentials, account lockout, reauthentication, and ended sessions |
| `authorization` | Consent, device approvals, authorization revocation, and token revocation or replay |

Each record names a public action (such as `role_update` or `sign_in`), its
outcome (`success` or `failure` with a failure reason), the actor (`user`,
`client`, `system`, or `anonymous`), the target, the OAuth client involved, and
the request's client IP address, User-Agent, and request/trace identifiers.
Actor and target names are snapshotted when the record is written, so the log
stays readable after renames and deletions. Changes list only the attributes
that changed: values for ordinary fields, added and removed members for
collections such as roles, permissions, and scopes, and a bare "changed" marker
for secrets. Passwords, authenticator secrets, recovery codes, and token
contents are never recorded. Enumerated columns hold the stable values of the
backend enums; a stored value the backend does not recognize is rejected as a
corrupt record.

A sign-in produces one record, not one per protocol step: success with the
methods used, or failure with its reason. A failure before the person is
authenticated has an anonymous actor and the account as its target. Rejections
at identifier entry are recorded too: `account_locked` and `account_disabled`
target the account, while `unknown_account` has no target and never stores the
entered identifier; its IP address and User-Agent still show where repeated
attempts come from. Login state
transitions, activity touches, polling timestamps, and replay counters do not
produce records.

A client secret or assertion rejected at any client-authenticated endpoint
(token, PAR, revocation, introspection, device authorization) is a failed
`client_authenticate` record with an anonymous actor and the client as its
target; an unknown `client_id` or a malformed request is not. Ending a session
through RP-initiated logout names the client when a verified `id_token_hint` or
an accepted registered post-logout redirect URI identifies it. Work Identity
does on its own, such as installation, creating the first pseudonymization key,
and scheduled key rotation, is recorded with the `system` actor.

Converting a pseudonym is recorded although it changes nothing: computing the
pseudonyms of a user or session, or finding the one behind a pseudonym, is a
`management` record whose target is that user or session. A lookup without a
match discloses nothing and is not recorded.

Repositories write each record in the same transaction as the change it
describes, in a single statement, so a failed audit insert rolls the change back
and auditing adds no extra round trip. The journal stores IP addresses and
User-Agents, which are personal data; plan retention accordingly.

The audit repository exposes append and read operations only. Database roles
must separately restrict direct modification of historical facts; application
append-only behavior does not restrict a privileged database operator.

## Pseudonyms in telemetry

Logs, traces, and business events name users and sessions by a pseudonym instead
of their ID. It stays the same for as long as one key is in use, so
records can still be correlated:

```text
hmac:<key id>:<user_oid|session_oid>:<hex digest>
```

The digest is an HMAC-SHA256 of the field name and the ID. The key ID is the one
Console shows under **Settings → Pseudonymization keys**. The audit log is not
telemetry: it stores the IDs themselves and is protected by `audit.read`.

Identity creates the key at first start and replaces it every 60 days, or when an
administrator rotates it; it cannot be supplied through configuration. A new
key changes every pseudonym from then on. Replaced keys, expired ones included,
stay available for conversion until they are revoked. Revoking one permanently
ends the conversion of the pseudonyms it made. Until the key is loaded at
startup, the fields render as `[REDACTED]`.

**Pseudonyms** in Console converts in both directions. An ID gives one pseudonym
per key, to search logs with. A pseudonym gives the user or session; nothing
stores that relation, so Identity recomputes the pseudonym of each existing
object until one matches, and a deleted user or session cannot be found any
more. Conversion requires `pseudonym.convert` and recent multi-factor
authentication. The permission is separate from `audit.read` and `key.read`,
is not available to machine clients, and only the Owner role has it by default.

## Secrets at rest

Secrets Identity must read back in the clear are sealed before they reach the
database. Passwords and recovery codes are hashed instead, and opaque tokens
keep their own protection.

| Secret | Owner | Opened when |
|---|---|---|
| Signing, request encryption, data protection, and pseudonymization key material | The key | The key ring loads, at startup and on refresh |
| Authenticator app (TOTP) seed | The user's credential | A code is verified |
| Client secret | The client credential | The client authenticates |
| SMTP password, OAuth client secret, and refresh token | The `email.delivery.authentication` setting | Delivery settings load |

Public keys, public JWKs, and the client secret hint (its last four
characters, for secrets longer than four) stay readable.

### Storage

Each sealed value is one row of the `secret` table. In the owner's data the
secret's field holds only `{"secret_ref":"<uuid>"}`. Each secret has its own
random data encryption key, sealed with XChaCha20-Poly1305. That key is in turn
wrapped by a key encryption key (KEK) and stored with the key's id. The
ciphertext is bound to the secret's id, owner kind, owner, and purpose. A
reference copied to another owner or field does not open. Ownership is always
taken from the owner record being read, never from the secret row.

The relation between owner and secret has no foreign key. The owner kinds
are polymorphic, and the store could later live outside the database. The owner
repository instead writes and deletes secrets in the transaction that changes
the owner. A secret is deleted together with its owner, and an old value is
deleted when the setting that held it is saved with a new one.

### Key encryption keys

KEKs never enter the database. Startup configuration names each one by id,
reads its value from a file or an environment variable, and picks the
`active_key` that seals new secrets:

```yaml
key_encryption:
  active_key: 2026-12
  keys:
    2026-12:
      file: /run/secrets/identity-kek-2026-12
    2026-06:
      file: /run/secrets/identity-kek-2026-06
  retired_keys: [2026-06]
```

Each key is standard base64 of 32 random bytes. A configuration change takes
effect on restart. Configuration is rejected in these cases:

- the active key is missing;
- a retired key is not configured;
- the active key is listed as retired.

Never reuse a key id for different key material. Back up every KEK apart from
the database: a database backup is unreadable without the keys that wrap it.

### Rotation

1. Add the new key to every instance, keeping the old one active, and roll out.
2. Make the new key active, list the old one in `retired_keys`, and roll out.
   Every ten minutes, a background job moves the secrets of retired keys to
   the active key, in batches. Only how each data key is wrapped changes. A
   secret its owner replaces meanwhile is left alone. An interrupted run
   continues on the next one. An instance still on the old configuration
   never moves anything back.
3. When `identity.secret.stored` shows that the retired key wraps nothing,
   remove it from the configuration and the secret store, and roll out.

The [Helm chart](../deploy/helm/identity/README.md) exposes the same settings
as `identity.keyEncryption`.

### When a secret cannot be opened

A secret fails to open when its KEK is not configured, or when its row is
missing or does not match its owner. The failure is logged and reported as a
business event with its reason class, never with secret material. Its effect
depends on the owner:

- **Key material:** an instance does not become ready at startup. On refresh,
  the key is left out of the ring and the remaining keys keep serving.
- **Authenticator app seed:** the sign-in fails as a server error. It counts
  neither as a wrong code nor as a reason to fall back to another factor.
- **Client secret:** that credential cannot authenticate; the client's other
  secrets still work.
- **Email delivery:** the delivery settings become unavailable. Nothing is
  sent, and never with the credentials they replaced. Queued messages are
  given up as `secret_unavailable` until the settings are saved again or the
  key is configured.

Each rotation run also records gauges:

- `identity.secret.stored`: secrets per key id and state (`active`, `retired`,
  `held`, or `unavailable`). An `unavailable` key with secrets is logged as a
  warning.
- `identity.secret.unowned`: secrets no owner references; it should stay at
  zero.

### Exposure and recovery

Rewrapping does not undo the exposure of a KEK: a copy of the database taken
while that key was in use stays readable with it. After an exposure, configure a
new key and retire the exposed one. Then replace what it protected:

- rotate signing, encryption, and data protection keys;
- rotate the pseudonymization key: whoever holds it can test which user or
  session a pseudonym stands for. Revoking the old key does not undo that, and
  ends your own conversion of its pseudonyms;
- issue new client secrets;
- replace the SMTP credentials;
- ask users to enrol their authenticator apps again.

Restoring a database backup needs every KEK that wrapped a secret at the time
of the backup.

## Authentication browser windows

Installation records issuer, login and console addresses independently. Those
settings configure first-party client callbacks and allowed API origins.
Authentication uses a browser popup; no first-party iframe allowlist is loaded
or sent. Login and Console deny framing. The API sends `X-Frame-Options: DENY`
on every path except `/openid/check_session`, which keeps its deliberate
framing exception for OIDC session monitoring.

The login transport and sealed account cookies retain SameSite=Lax. Popup
callbacks validate request state and target the exact opener origin. Console
also verifies the popup window, PKCE, ID-token signature and original subject
before replacing its in-memory session. Account callbacks exchange tokens on
the server and post only a state-bound result. Neither tokens nor PKCE verifiers
are sent through window messages. Closing or failing authentication never
replays a pending mutation. Popup blockers have an explicit retry and full-page
fallback.

An interrupted scope-state confirmation retains its original target, action and
UUID expected version in subject-and-issuer-scoped draft storage. Successful
reauthentication restores that confirmation without submitting it. The user
must explicitly retry; concurrent changes still produce the normal version
conflict rather than silently replacing the expected version.

## Post-quantum cryptography

Identity defaults Console-created signing keys to **ML-DSA-65** (NIST FIPS 204) with pure-Rust RFC 9881 self-signed X.509 v3 certificates (`x5c`/`x5t`/`x5t#S256`), while keeping classical algorithms (`ES256`, `RS256`, `PS256`, `EdDSA`) available for relying-party compatibility. The installer offers no default: the administrator chooses the first signing key's algorithm. Every signing key certificate asserts only the `digitalSignature` key usage.

- **Transport (TLS 1.3)**: Server and outbound `rustls` connections unconditionally initialize the `aws-lc-rs` crypto provider preferring hybrid `X25519MLKEM768` key exchange.
- **Crypto backends**: Identity does not link OpenSSL. Classical JOSE signing, verification and key generation go through `josekit`, whose backend is chosen by its feature in the workspace `Cargo.toml`; X.509 certificates are encoded and parsed as plain DER (`crypto::x509`), and hashes outside JOSE use RustCrypto. ML-DSA, ML-KEM and HPKE call `aws-lc-rs` directly, and the `rustls` provider is installed by `identity-boot`. Passkeys verify through `webauthn-rs` on RustCrypto.
- **Key separation**: Signing, request encryption, data protection and pseudonymization keys are distinct, and each rotates and is revoked on its own. Signing needs a published signing binding and decryption an encryption binding for the exact algorithm, so neither key can stand in for the other. The last active signing, data protection or pseudonymization key cannot be revoked; the last request encryption key can, which withdraws the feature.
- **JOSE Encryption (JWE)**: Supports `HPKE-9` / `HPKE-9-KE` (`MLKEM768-X25519`), `HPKE-12` / `HPKE-12-KE` (`ML-KEM-768`), and `HPKE-13` / `HPKE-13-KE` (`ML-KEM-1024`) with `SHAKE256` + `AES-256-GCM`.
- **Token and header sizing**: Browser session cookies store only encrypted opaque `SessionOid` UUIDs and are unaffected by post-quantum signature sizes. However, `ML-DSA-65` signed JWTs are ~4.6 KB (`ML-DSA-87` ~6.5 KB). Reverse proxies in front of Identity or relying parties should configure header and request-line buffers of at least 16 KB (for example, `large_client_header_buffers` in Nginx) to accommodate `Authorization: Bearer` headers and RP-initiated logout `id_token_hint` URLs. Clients that cannot carry tokens of this size can be switched to [opaque access tokens](protocol.md#token-claims); ID Tokens are always signed, so a client should read them once and not keep them in a cookie.
