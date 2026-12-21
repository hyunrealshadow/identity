# Authentication flows

[Documentation index](README.md) · [Protocol reference](protocol.md) · [Authorization model](authorization.md) · [Security](security.md)

This page traces how a browser or a device becomes a session, how that session
becomes a grant, and how a grant becomes a token. Two layers meet here:

- The **protocol layer** validates an authorization request, issues codes and
  tokens, and enforces the client policy in [protocol.md](protocol.md).
- The **login interaction** is the staged form flow served by
  [Login](../apps/login/README.md). It collects credentials, decides whether a
  session may exist yet, and records which account and consent decision the
  request is bound to.

Policy about what a token may then do lives in
[authorization.md](authorization.md). Assurance levels, freshness windows, and
session rules are summarized in [security.md](security.md).

- [Where each step happens](#where-each-step-happens)
- [The login interaction](#the-login-interaction)
- [Credential stages](#credential-stages)
- [Assurance and freshness](#assurance-and-freshness)
- [Sessions and account selection](#sessions-and-account-selection)
- [Consent](#consent)
- [Continue and code issuance](#continue-and-code-issuance)
- [Refreshing tokens](#refreshing-tokens)
- [Device authorization](#device-authorization)
- [Reauthentication for API calls](#reauthentication-for-api-calls)
- [Logout and session termination](#logout-and-session-termination)
- [Diagnostics](#diagnostics)

## Where each step happens

| Step | Endpoint | Owner |
| --- | --- | --- |
| Authorization request | `GET`/`POST /oauth2/authorize` | Protocol layer |
| Sign-in stages | `GET /login`, `POST /api/auth/login/*`, `POST /api/auth/login/challenge` | Login |
| Consent | `GET /consent`, `POST /oauth2/consent` | Login and protocol layer |
| Return to the protocol | `GET /oauth2/continue` | Protocol layer |
| Code or device redemption | `POST /oauth2/token` | Protocol layer |
| Device verification entry | `GET /device`, `POST /oauth2/device` | Login and protocol layer |
| Email verification link | `GET`/`POST /verify-email`, `POST /internal/email-verification` | Login and account service |
| Self-registration | `GET`/`POST /login/register`, `POST /api/auth/login/registration[/check\|/confirm]` | Login |
| Invitation link | `GET`/`POST /invitation`, `POST /internal/invitation/check\|accept` | Login and invitation service |
| RP-initiated logout | `GET`/`POST /openid/logout` | Protocol layer |
| Back-channel and front-channel logout | client `backchannel_logout_uri` / `frontchannel_logout_uri` | Protocol layer |

The browser never receives a token from the sign-in pages. Those pages return a
protected session identifier and a continue URI; the code stays inside the
protocol layer.

## The login interaction

An authorization request that needs a user opens an interaction identified by an
encrypted `login_id`. The identifier is not a session and carries no authority on
its own; it only lets the next stage find the stored request, the selected
client, and the requested authentication context.

```text
Created ─▶ IdentifierVerified ─▶ MfaRequired ─▶ Authenticated
                 │                    │              ▲
                 ├─▶ MfaEnrollmentRequired ─▶ (enrollment) ─▶ Authenticated
                 ├─▶ PasswordChangeRequired ─▶ (new password) ┘
                 └─▶ Expired / Failed (terminal until a restart)
```

| Status | Meaning | What may follow |
| --- | --- | --- |
| `Created` | Interaction opened, no identifier accepted yet | Identifier submission |
| `IdentifierVerified` | User identified (or, while account existence is concealed, any identifier entered), first factor not yet accepted | Password, passkey, email code or link |
| `MfaRequired` | First factor accepted, a second factor is still required | OTP, recovery code, passkey |
| `MfaEnrollmentRequired` | The verified factors fall short of the requested class and the user has no credential that meets it | `aal2`: the user chooses a passkey or an authenticator app (only the app when passkeys are unavailable); an app completes the session, a passkey is registered and then used. `phr`: passkey registration, then a passkey challenge (an existing passkey may also be used) |
| `PasswordChangeRequired` | Every requested factor is verified, but the account must replace its password first: its required actions include `change_password`, or the password is older than the password lifetime | A new password, then a completed session |
| `Authenticated` | Session established and bound to the interaction | Continue to consent or the protocol |
| `Expired` | Interaction lifetime elapsed | Restart only |
| `Failed` | Bounded failure such as a locked or disabled account | Nothing |

Rules that keep the stages honest:

- **No session before the second factor.** When a second factor is required, the
  password stage records `MfaRequired` but creates no session. A session appears
  only when the credential stage that completes the flow succeeds.
- **Account switching has a narrow window.** An interaction may switch accounts
  only while it is at `IdentifierVerified`, `MfaRequired`, or
  `MfaEnrollmentRequired`, and never when the interaction was opened as forced
  reauthentication. A restart is allowed only from `Expired` and keeps the
  already-selected account, so it cannot become an account switch.
- **Enrollment keeps its own interaction.** Adding an authenticator app or a
  passkey withdraws credentials issued under the user's earlier credential set.
  When it is enrolled inside `MfaEnrollmentRequired`, the pending
  authorization or device request of that interaction is kept so the sign-in
  can complete; the user's other pending interactions and issued tokens are
  still withdrawn.
- **A required password change comes last.** It is asked for only after every
  requested factor succeeded, so a password alone never lets anyone set a new
  one. The interaction keeps the established `acr` and `amr`; the challenge
  answers `password_change_required` with a `continue_uri` to
  `/login/change-password`. The new password follows the password policy,
  including the recent-password check, ends the account's other sessions with
  their grants, and then the session is issued. Accounts without a password
  are never held here.
- **Failures are bounded.** Challenge errors report `invalid_credential`,
  `too_many_attempts`, `account_locked`, `account_disabled`, `login_expired`, or
  `invalid_state`. They do not reveal whether an identifier exists.
- **Interactions expire.** Each interaction has its own lifetime; an expired
  interaction cannot be revived by resubmitting a form. The authorization
  request lives at least five minutes longer, and never less than ten. While it
  is open, the expired interaction can be restarted for it. Once it is gone or
  answered, every step shows the sign-in as expired and leads back to the
  application: its `initiate_login_uri`, else its `client_uri`, or the known
  address of the built-in Login and Console. An application with none of these
  gets the explanation without a button.

### Concealing whether an account exists

The authentication setting `auth.login.identifier_enumeration_allowed`
(Console: *Reveal whether an account exists*) defaults to `true`, where an
unknown, locked, or disabled account is rejected at the identifier step. When it
is `false`:

- Every identifier reaches `IdentifierVerified` and continues to the password
  step. The interaction keeps the identifier as entered and shows only that, not
  the account's name or picture, and offers only the password (and email
  sign-in when it is on, for every identifier alike).
- A wrong password, an unknown account, and an account without a password all
  fail with the same error (code `11027`) after comparable
  hashing work. Reaching the lockout threshold is not reported either.
- A locked or disabled account is disclosed only after its correct password.
- Passkeys, authenticator codes, and recovery codes are refused before the
  password succeeds, so a passkey-only account cannot sign in from the
  identifier step. Selecting an existing browser session is unaffected.
- Identifier-stage rejections are still written to the audit log.
- Requesting a sign-in email answers the same whether or not anything is
  sent: the resend interval and send limit are kept on the interaction's
  authentication challenge, the email is composed and sent in the background,
  and a code for an unknown account fails like a wrong one.

### Email sign-in

The authentication setting `auth.login.email_sign_in_enabled` (Console:
*Email sign-in*, default `false`) lets an account with a **verified** email
address use a one-time code or link sent to it instead of its password. It can
be turned on only while email delivery is configured, and is not offered while
delivery is off.

- It is a first factor for `aal1` only: offered at `IdentifierVerified`, never
  in `MfaRequired`. An email address is not an authenticator (NIST SP 800-63B
  §3.1.3.1), so a request that requires `aal2` or `phr` neither offers nor
  accepts it, and an account with an authenticator app or passkey that signs
  in by email and then completes that factor still holds `aal1`. The session
  records `urn:identity:amr:email` (RFC 8176 registers no email value) in
  place of `pwd`.
- One email carries a 6-digit code and a single-use link to
  `{login_domain}/login/email?login_id=…&token=…`. Both expire after 10 minutes
  and sending extends the interaction to at least that long. Opening the link
  only shows a confirmation; the sign-in happens when the user continues, so a
  mail scanner that fetches the link cannot use it.
- A resend replaces the previous code. Sends are at least 60 seconds apart and
  at most five per interaction; the code allows five wrong attempts per
  interaction, which also count towards the account lockout.
- The code is stored only data-protected and the link only as a SHA-256
  digest, in the interaction's authentication challenge, which the successful
  verification consumes.
- The message uses the template translation that matches the account's locale,
  then the request's `ui_locales`, then the Login page language (exact tag
  first, then the same language), and otherwise the template's default content.

### Password reset

The authentication setting `auth.login.password_reset_enabled` (Console:
*Password reset*, default `true`) lets someone who forgot their password set a
new one from the password step. It is offered only while email delivery is
configured, can be turned on only then, and needs an account with a password
and a **verified** email address. Email templates: *Password reset*.

- The password step links to `/login/reset-password?login_id=…`, which emails
  a single-use link to `{login_domain}/login/reset-password?login_id=…&token=…`.
  The link belongs to that interaction, expires after 15 minutes, and sending
  extends the interaction to at least that long. Sends follow email sign-in:
  at least 60 seconds apart, at most five per interaction; a new send replaces
  the previous link.
- Opening the link only shows the new-password form; the link is used up when
  the password is replaced, so a rejected password (same policy as a password
  change) or a mail scanner fetching it leaves it usable.
- Replacing the password revokes every session of the account with its grants
  and fails its other pending logins, in the same transaction as the audit
  record `ACCOUNT_PASSWORD_RESET`. The interaction the link came from stays at
  `IdentifierVerified` with its failed attempts cleared, and a lockout from
  failed attempts ends. The user returns to the password step and signs in
  with the new password; an enrolled second factor is still required.
- Not offered from an interaction that started from an existing session
  (reauthentication), since the reset would end that session.
- While the interaction conceals whether an account exists, the reset is
  offered for every identifier and the send answers the same whether or not an
  email goes out.
- A temporarily locked account is still refused at the identifier step, so
  it waits for the lock to expire before it can reach the reset.

### Self-registration

The authentication setting `auth.login.registration_enabled` (Console:
*Self-registration*, default `false`) lets someone without an account create
one from the identifier step. It is offered only while email delivery is
configured and can be turned on only then. Email template: *Registration*.

- The identifier step links to `/login/register?login_id=…` while the
  interaction is still at `Created` and has no account or session bound. The
  page asks for an email address first and emails a single-use link to
  `{login_domain}/login/register?login_id=…&token=…`. The link belongs to that
  interaction, expires after 15 minutes, and sending extends the interaction to
  at least that long. Sends follow email sign-in: at least 60 seconds apart, at
  most five per interaction; a new send, to the same or another address,
  replaces the previous link.
- The page never reveals whether an address has an account: the answer is the
  same, the email is sent in the background, and an address that already has
  an account receives a notice to sign in (or reset the password) instead of a
  link.
- Opening the link shows the address it verifies and asks for a username and
  password. The password follows the same policy as any new password. The link
  is used up only when the account is created, so a taken username or a
  rejected password leaves it usable.
- Creating the account uses up the link, creates the user with the address
  already verified and the password, binds the account to the interaction at
  `IdentifierVerified`, and writes `ACCOUNT_REGISTER`, all in one transaction.
  The user continues at the password step and signs in with the new password,
  so the request's assurance requirements apply as to any other account.
- A registered account has no roles or group memberships; an administrator
  grants access as for any other user.

### Invitations

An administrator can create a user without a password and invite them to set
their own (`createUser` with `sendInvitation: true`, or `sendUserInvitation`
for a user who has no password yet). It needs email delivery and the Login
address. Email template: *Invitation*.

- The account exists, with its groups and roles assignable at once, but cannot
  sign in until the invitation is accepted. `User.invitation` shows when the
  outstanding link was sent and when it stops working; the Console marks the
  user *Invited* or *Invitation expired*.
- The link points at `{login_domain}/invitation?token=…`, needs no session, and
  is valid for seven days. Only a SHA-256 digest of its token is stored. An
  account has at most one outstanding invitation: sending another replaces the
  link, at least 60 seconds after the previous one. Creating and each send
  write `USER_INVITE`.
- Opening the link only shows the account; the password is set when the form
  is submitted, so a mail scanner that fetches the link cannot use it. The
  Login server passes the token to Identity's private workload listener.
- Accepting sets the first password (same policy as any new password), marks
  the address verified, removes the invitation, renews the account `version`,
  and writes `ACCOUNT_INVITATION_ACCEPT` in one transaction. The user then signs
  in from the account center or any application.
- The invitation stops applying when the account's address changes, when the
  account is disabled, or when it gets a password some other way (for example
  an administrator's password reset, which also removes it). The email is
  queued with the link (see [emailed codes and links](#emailed-codes-and-links)).
  `User.invitation.delivery` shows whether the latest email is queued, was
  accepted by the mail server, or was given up and why; the Console shows it
  on the user's Security tab, follows a queued email for a short while, and
  marks the user *Invitation not delivered*. An outcome of an email whose link
  was since replaced is not recorded. A failed invitation is sent again from
  the Security tab.

### Email address verification

An account's email address is verified by following a single-use link emailed
to it. Only a verified address can be used for [email sign-in](#email-sign-in).

- From the account center the user can send a link to their current,
  unverified address, resend it, or withdraw a pending change.
- Changing the address there (which needs recent authentication) sends the link
  to the **new** address; the current address, and whether it is verified, stay
  in place until the link is followed. Entering the current address again
  withdraws a pending change. While email delivery is off, the address is
  replaced at once and is unverified.
- The link points at `{login_domain}/verify-email?token=…` and needs no
  session, so it works on another device. Opening it only shows a
  confirmation; the address is verified when the user continues, so a mail
  scanner that fetches the link cannot use it. The Login server passes the
  token to Identity's private workload listener.
- A link is valid for 24 hours and is consumed by its use. Only a SHA-256
  digest of its token is stored. An account has at most one outstanding link:
  a new request replaces the previous one, and any later change of the account's
  address, by the user or an administrator, voids it. When the link is
  followed, another account that has taken the address in the meantime makes it
  fail.
- Sends are at least 60 seconds apart and at most five per account in 24
  hours, whichever address they go to.
- Verifying replaces the address when needed, marks it verified, renews the
  account `version`, and writes an `ACCOUNT_EMAIL_VERIFY` audit record in the
  same transaction. A failed audit write leaves the address and the link
  unchanged. Profile-like changes such as this do not revoke sessions or
  grants.
- The message uses the `email_verification` template, localized like the
  sign-in email from the account's locale and then the request language.
- An administrator can mark an address verified or unverified when editing the
  user in the Console; a changed address otherwise starts out unverified.

### Emailed codes and links

Every emailed code or link above is an authentication challenge, kept in one
store with the passkey and authenticator-app enrollment challenges.

- A challenge belongs to an interaction (sign-in email, password reset,
  registration), to a session (passkey and authenticator enrollment), or to the
  account alone when its link needs neither (email verification, invitation).
  Ending the interaction or session removes its challenges; disabling the
  account or revoking its sessions does not remove an account's verification
  or invitation, which check the account's state when used.
- An account has at most one challenge of each account-only kind, and its link
  is found by the SHA-256 digest of the token, the only form stored. A link
  that belongs to an interaction is looked up through the interaction and its
  digest compared in constant time. Links are 32 random bytes in base64url.
- The email is rendered before the challenge is stored and queued in the same
  transaction, so a stored challenge always has its email on the way and a
  refused send queues nothing. A worker delivers it, woken as soon as the
  transaction commits. A transient SMTP failure is tried again after 5 s,
  30 s, 2 min and 10 min while the code or link still works; an expired
  message, a permanent failure (a permanent 5xx rejection by the mail server,
  an invalid address, failed authentication, delivery turned off) or the last
  failed attempt gives it up. Each delivery
  and each abandoned message is logged and reported as an `email.delivery`
  event with the template kind and a reason, never the content. The queued
  job holds the message data-protected and is removed once it finishes. A
  worker that stops mid-delivery has its message picked up again, so a message
  can rarely arrive twice.
- Responses report that an email was sent once it is queued. While an
  interaction conceals whether an account exists, the email is composed and
  queued, or not, without changing the answer.
- Each kind sets how often its email may go out:

  | Kind | Interval | Limit |
  | --- | --- | --- |
  | Sign-in, password reset, registration | 60 seconds | five per interaction for each kind |
  | Email verification | 60 seconds | five per account in 24 hours |
  | Invitation | 60 seconds | none (sent by administrators) |

## Credential stages

| Method | Requirements and behaviour |
| --- | --- |
| Password | 15–1024 characters (the configured minimum is never below 15, the NIST SP 800-63B minimum for a password that may sign in alone), checked against the configured policy and breach check. Five failed attempts lock the account; an administrator unlock is required when the lock is permanent. |
| Passkey | WebAuthn registration and assertion; the relying party ID is the host of `app.login_domain` and the origin must match exactly, including the port. Challenges live five minutes, are consumed atomically, and are invalidated by a stage change, identity reset, or session revocation. Requires JavaScript. |
| Authenticator app (TOTP) | Time-based one-time code. Enrollment starts and confirms inside the interaction, and the algorithm used for new enrollments can be changed afterwards from account security. |
| Email code or link | First factor for `aal1` only, for a verified address while email sign-in is on; see [email sign-in](#email-sign-in). Works without JavaScript. |
| Recovery code | One-time code from the enrolled set, each stored under its own salted Argon2id hash. Reported as `urn:identity:amr:recovery-code` rather than as `otp`, so a recovery sign-in is distinguishable from a normal TOTP sign-in. Using one emails the account a [security notice](security.md#security-notifications). |
| Client credentials | No user interaction. The client authenticates itself and receives only its own authority. |

Users may prefer passkeys, then an authenticator app; the preference changes
which method is offered first and never weakens a requirement. Management of
factors happens in the account center under security, not during an interactive
protocol flow.

## Assurance and freshness

Interactive sessions carry an authentication context class reference. The
classes are defined once, by `AuthenticationContextClass` in
`src/domain/authentication/acr.rs` (mirrored for the frontends in
`packages/graphql-access/src/acr.ts`), and discovery advertises them in
`acr_values_supported`:

| ACR | Meaning | Established by |
| --- | --- | --- |
| `aal1` | One factor | Password |
| `aal2` | Two distinct factors | Password plus a one-time or recovery code, or a passkey. An emailed code never counts |
| `phr` | Phishing resistant | A user-verified passkey |

`phr` is the OpenID EAP ACR Values name registered in the IANA LoA registry.
`aal1` and `aal2` are this instance's own values; federation profiles from that
registry are not used because they carry the federation's policy obligations.
`phrh` is not offered: a synced passkey cannot prove a hardware-bound key.

The classes are nested for the methods offered here: a passkey is
user-verified, so `phr` also satisfies `aal2`, and `aal2` satisfies `aal1`.
`acr_values` (and a client's `default_acr_values`, used when a request names
none) list the acceptable classes in order of preference; meeting any one of
them satisfies the request. Values this instance does not define are ignored,
and a list of only such values asks for nothing. An existing session and a new
login apply the same rule: a new login needs only the weakest class listed, so
`aal2 aal1` asks for no second factor, just as an existing `aal1` session
already satisfies it. The login keeps the whole ordered list
(`login.requested_acr_values`): the weakest class is its requirement and the
first is its preference. A request that prefers `phr` is offered an enrolled
passkey first, ahead of the user's own method order, without being required to
use one: `phr aal2` still accepts a one-time code. A request for `aal2` from a password-only user becomes
`MfaEnrollmentRequired` rather than a silent downgrade.

A `phr` request prefers a passkey. A one-time or recovery code still verifies a
second factor, after which the user registers a passkey on this device (with
recovery codes, when the account has none) and authenticates with it;
registration alone authenticates nothing. The bootstrap is only as phishing
resistant as the factors that authorized it.

The session stores the class actually established, and management admission
uses it. The `acr` claim reports the most preferred requested class the session
meets, so a client that checks the value against its own list recognizes it: a
passkey session answering `acr_values=aal2` reports `aal2`. Without a request the
established class is reported. Code exchange and refresh recompute the claim
from the live session and the original request. Freshness is separate:
`max_age` is measured from the authentication event, and the window is measured
from the moment the stage completed, not from when the session was first created.
A forced reauthentication upgrades the bound session in place, so the user
keeps one session while the newer assurance and timestamp apply. For that bound
session the second-factor stage may be the only step requested, but a one-time
code never replaces the password stage for an interaction that is not already
bound to a session. The bound interaction starts from the session's own `amr`:
a step-up to `aal2` skips the password stage only when that session was
established with a password, so an email-only session must still present its
password, and nothing is reported that was not verified.

When the API needs a stronger level than the request currently presents,
[authorization.md](authorization.md#authentication-requirements) defines the
requirement and the step-up response. In the browser, reauthentication runs in a
popup and never replays the pending write.

## Sessions and account selection

- A session is created only for an interactive grant, and it is presented as an
  opaque browser cookie. The session identifier is separately protected and is
  not the same value as the authentication interaction.
- `prompt=select_account` asks the user to choose; without it, a valid session may
  be reused when the requested assurance and freshness still hold.
- Choosing an account records a selection source: `Auto` for a reused session,
  `AccountPicker` for an explicit choice, `FreshLogin` for a completed sign-in,
  and `Reauthentication` for a forced step-up. The last one never allows the
  interaction to drift to a different account.
- `login_hint` is accepted and carried through third-party initiated requests, but
  it does not by itself select a session or prove an identity.
- A user with several remembered accounts can sign out only the session named by
  a verified `id_token_hint`, never another remembered account.

## Consent

Consent is stored per client and user, not per token. A client authorization
carries one of three consent states:

| State | Effect on continue |
| --- | --- |
| `Approved` | Proceeds to code issuance |
| `Denied` | Ends the request with `access_denied` |
| `Pending` | Shows the consent page, unless the client is configured to skip consent and the request did not ask for it |

`prompt=consent` forces the page even for a client that normally skips it;
`prompt=none` cannot display it and returns `consent_required` instead. A
client-level setting may skip the page altogether, which records an approval
without asking; that is still not a permission grant, and the scopes remain the
intersection of what the client may request and what the user currently holds.

## Continue and code issuance

After the interaction reaches `Authenticated`, the browser is sent to
`/oauth2/continue`, which completes the stored request and returns the client to
its `redirect_uri` with an authorization code and the request `state`. The code
is single use, short lived, bound to the client and redirect URI, and records the
session that completed the interaction. Tokens issued from it carry that
session's `sid` claim.

When an existing session satisfies the request without any credential being
presented during the interaction, completing the request writes a
`session_reuse` audit record naming the user and the client in the same
transaction. A request in which the user did sign in already has its `sign_in`
or `session_reauthenticate` record, so it is not audited twice.

At the token endpoint the authorization-code exchange rechecks the session before
issuing tokens. A revoked or expired session fails the exchange, and the code
cannot be redeemed twice.

## Refreshing tokens

- Refresh tokens rotate and are single use, with no reuse grace period. Spending
  the presented token and storing its successors is one transaction, so a failed
  refresh leaves the token usable and concurrent requests rotate it once.
- Reuse detection matters: presenting an already-replaced refresh token revokes
  the whole token family and writes a failed `token_replay` audit record. The
  record is written once per family, however often and on however many nodes its
  tokens are presented again. Authorization codes follow the same rule.
- A token that was never replaced and has expired or been revoked, and any token
  whose grant was already ended by revocation, sign-out, or another security
  event, is rejected with `invalid_grant` but is not a replay; the event that
  ended it has its own audit record. A replaced token stays a replay after its
  own expiry.
- A failure to evaluate the current scope is a server error, so the client keeps
  its token and may retry.
- Management scopes are never persisted as a refreshable grant; such a request is
  rejected rather than silently downgraded.
- A machine token is withdrawn through the client credential that issued it.

### The account center holds no refresh token

Login keeps its account-center tokens in an encrypted cookie that every tab and
every Login replica reads. Browsers limit a cookie to about 4 KB, so Login is
issued opaque access tokens and stores only the claims it needs from the ID
Token, never the token itself. If a session still does not fit, sign-in ends with
an error instead of redirecting in a loop. A single-use refresh token cannot be shared that way:
concurrent requests would present it twice and end the grant. Login therefore
does not request `offline_access`. When its access token expires, the provider
session renews it:

- A page load goes through `GET /oauth2/authorize` without `prompt`, with the
  account's `login_hint`, and returns to the page. A live session that satisfies
  the request answers without asking for credentials, and the renewal is audited
  as `session_reuse`.
- An action opens the same request in a popup, so the page keeps its drafts. The
  callback accepts only the account that held the expired token, and the user
  submits again.
- A token the API rejects, rather than one that reached its own expiry, recovers
  through ordinary sign-in.

Each pending authorization keeps its state and verifier in its own short-lived
cookie, so tabs that renew at the same time do not replace each other's flow.

## Device authorization

Device clients use the RFC 8628 flow:

1. The client posts its client identifier and scopes to `POST /oauth2/device`.
2. The response carries a device code, a short user code, the verification URI,
   the expiry, and the polling interval.
3. The user opens the verification page at `/device` on Login, enters the user
   code, and is walked through the same sign-in and consent stages as a browser
   request.
4. The client polls `POST /oauth2/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`.

Details that matter for implementers:

- The device code is 256 bits and is stored only as a SHA-256 digest. The user
  code is eight characters drawn from a 20-character alphabet without ambiguous
  glyphs; the stored value is normalized for lookup, and a display form with a
  separator is returned to the user.
- The default request lifetime is 600 seconds and the default polling interval is
  five seconds; both are configurable within validated bounds. Polling too early
  adds five seconds to the advertised interval.
- Polling errors are `authorization_pending`, `slow_down`, `access_denied`, and
  `expired_token`.
- Redemption prepares the token set before touching persistence, then revalidates
  under a row lock and commits consumption together with the token records. A
  failed attempt leaves the code redeemable, and two concurrent polls cannot mint
  two token sets.

## Reauthentication for API calls

The Console and the account center call the GraphQL API with the user's session.
Both open a form or confirmation dialog that needs fresh authentication through
one shared step-up gate (`@identity/hooks`). Each application supplies only how
it checks the operation and how reauthentication continues:

- The Console evaluates the operation's generated `@access` metadata against
  the current token. The account center asks its server, which runs a
  preparation check, or a preparation such as starting an authenticator
  enrollment, without sending form data or running the write.
- If reauthentication is required, the dialog stays closed and its trigger
  waits while the popup runs. After successful authentication the dialog opens
  on its own. The Console resumes when the popup replaces the session; the
  account center returns to the dialog's page with `?resume=<dialog>`, which
  also survives a full-page sign-in. A cancelled or failed attempt leaves the
  dialog closed.

The Console rechecks when sending the operation because authentication can age
while a form is open.

The server remains authoritative and returns an
`insufficient_user_authentication` challenge when the request needs stronger
or more recent authentication. The clients use that challenge for recovery:

- The popup opens the authorization endpoint with the appropriate `acr_values`
  and `max_age`, reusing the session and identity hint where possible.
- The callback is validated for origin, `state`, window handle, and subject
  before the parent exchanges the code. A result from a stale or different
  session is rejected.
- The pending operation is not replayed. The client restores the user's draft and
  the user submits again, so a step-up cannot silently repeat a write.
- A step-up is not single-use. Its token serves every operation its scope covers
  until the operation's freshness window passes. Switching accounts or signing
  out drops it, and a password or TOTP change withdraws it with the account's
  other tokens.
- Explicit account switching uses `prompt=select_account`; ordinary sign-in omits
  `prompt`.

See [graphql.md](graphql.md#errors) for the error shape and
[security.md](security.md#authentication-browser-windows) for the browser-window
rules.

## Logout and session termination

- RP-initiated logout verifies `id_token_hint` when present, requires a
  `client_id` when a `post_logout_redirect_uri` is supplied, and accepts only a
  redirect URI registered for that client. `state` is appended to the redirect.
- Without `id_token_hint`, a `logout_hint` holding the `sid` of a session this
  browser remembers ends that session. A `sid` it does not remember ends nothing.
  Any other value is ignored, and the current session ends.
- Back-channel logout notifications are sent for clients configured with a
  back-channel URI. Each logout token is signed with the default signing key,
  typed `logout+jwt`, and carries `iss`, `aud`, `iat`, `exp` (two minutes after
  `iat`), `jti`, the back-channel logout `events` member, and `sid` and/or
  `sub`; front-channel notifications are rendered as a page of
  iframes whose Content-Security-Policy admits only the registered origins.
- Ending a session makes pending code exchanges fail and stops that session's
  refresh tokens. Access tokens already issued remain valid until they expire,
  which is why the revocation endpoint exists for a specific token.
- Revoking a refresh token ends its grant, including the access tokens issued
  from it, and writes a `token_revoke` audit record; revoking a single access
  token writes `access_token_revoke`. A client that revokes both at sign-out
  therefore leaves two records. Presenting an already revoked token again
  changes nothing and is not audited.
- Password changes revoke the user's other sessions, so they cannot refresh or
  finish a pending flow.

## Diagnostics

Every stage records structured events: sign-in attempts, lockouts, consent
decisions, code issuance, redemption failures, refresh reuse, logout, and
step-up rejections. Correlation identifiers travel in error details and
`x-request-id`, not in page furniture. See
[security.md](security.md#security-auditing) for what is audited and
[deploy/README.md](../deploy/README.md#observability) for where the telemetry
goes.

## Related pages

- [Protocol reference](protocol.md) — endpoints, client policy, PAR, resource indicators
- [Authorization model](authorization.md) — principals, scopes, effective permissions
- [GraphQL API](graphql.md) — bearer transport, `@access`, error envelope
- [Security](security.md) — password policy, MFA, sessions, auditing
- [Login guide](../apps/login/README.md) — routes, forms, passkeys, installer
