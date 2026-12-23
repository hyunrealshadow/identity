# GraphQL API

[Back to the documentation index](README.md) · [Authorization model](authorization.md) ·
[Protocol reference](protocol.md)

`/graphql` is the single API for account self-service, security settings, and
instance management. It complements the OAuth/OIDC and login-interaction
endpoints; it does not duplicate them as a REST management API.

- [Transport](#transport)
- [Schema conventions](#schema-conventions)
- [Access requirements](#access-requirements)
- [Pagination](#pagination)
- [Account and dashboard fields](#account-and-dashboard-fields)
- [Limits](#limits)
- [Errors](#errors)
- [Management scope catalog](#management-scope-catalog)
- [Generated artifacts](#generated-artifacts)

## Transport

| Aspect | Behaviour |
| --- | --- |
| Method | `POST` with `Content-Type: application/json`; `GET` with `query`, `variables`, and `operationName` in the query string |
| Mutations | `POST` only; a `GET` mutation returns `405` with `Allow: POST` |
| Authentication | `Authorization: Bearer <access token>`; the token audience must include `urn:identity:graphql` |
| Origin | Requests carrying a `Origin` header must match `graphql.allowed_origins` (public/login/console addresses); otherwise `403` with `OriginDenied` |
| Response type | `application/graphql-response+json; charset=utf-8` |
| Binding | The public origin, or a dedicated `graphql.server` binding/port |
| GraphiQL | Served on `GET /graphql` without a `query` parameter in non-production environments only |
| CORS | Preflight allows `authorization`, `content-type`, and `accept-language` |

Before any document runs, Identity validates the bearer token, requires the
GraphQL audience, and rejects tokens whose user is now disabled or locked. A
missing or invalid token yields `401` with
`WWW-Authenticate: Bearer realm="graphql", error="invalid_token"`.

## Schema conventions

- Queries are **flat functional fields** (`user`, `users`, `role`, `client`,
  `auditEvents`, `auditEvent`, `instanceOverview`,
  `effectivePermissions`, …). There are no `viewer` or
  `management` wrapper namespaces.
- Mutations are **explicitly named verbs** (`createUser`, `setRolePermissions`,
  `rotateAndRevokeKey`, …). A mutation that modifies an existing managed object
  takes an optimistic-lock token named for that object
  (`expectedVersion`, `expectedUserVersion`, …) and returns the replacement
  version. Account self-service inputs and session/credential actions address
  the current session or a named identifier instead.
- Mutation inputs accept `clientMutationId: String` (Relay convention); management
  inputs additionally accept `reason: String! = ""`. A reason is optional
  everywhere and never gates the operation.
- Payloads are typed per action (`CreateUserPayload`, `DeleteClientPayload`, …)
  and return the affected identifier, the new `version` when relevant, and
  either the updated node or a deletion flag.
- Object identifiers on the wire are Global IDs: unpadded base64url of
  `<Type>:` plus the 16 UUID bytes. Raw UUIDs are rejected; see
  [Identifiers](protocol.md#identifiers).
- Collection fields follow the Relay connection shape with
  `edges { cursor node }`, `pageInfo`, and an additional `totalCount`.
- Localized definitions accept `name`/`description` defaults plus optional
  `names`/`descriptions` translation maps; the viewing client selects the
  language and fallback.

## Access requirements

Every root field — and every nested field that is protected — publishes a
repeatable `@access(policy: AccessPolicy!)` directive. Repeated declarations are
**conjunctive**: all of them must hold.

```graphql
createGroup(input: CreateGroupInput!): GroupPayload!
  @access(policy: {
    scopes: ["group.write"]
    authentication: RECENT_AAL2
    maxAge: 300
    elevatedMaxAge: null
    userOnly: true
    runtime: true
  })
```

| Argument | Meaning |
| --- | --- |
| `scopes` | exact scope codes required at the same time; never inferred from prefixes |
| `authentication` | `SESSION`, `AAL2`, `RECENT`, `RECENT_AAL2`, or `ACCOUNT_SECURITY` |
| `maxAge` | maximum age of authentication in seconds; `null` means no fixed freshness window |
| `elevatedMaxAge` | freshness window once the account has registered a second factor |
| `userOnly` | machine principals are rejected |
| `runtime` | the server must additionally prove target, ownership, live authorization, delegation, or account state — the client cannot preflight it |

The values come from the same definitions the server enforces: management
scopes from the catalog below, account and self-service windows from the
authentication policy. The [authorization model](authorization.md) explains
assurance, freshness, and delegation.

Both frontends consume the generated metadata through `@identity/graphql-access`
to preflight the operation they are about to send: they traverse nested
selections, aliases, fragments, conditions, and variable defaults, refuse
locally on a missing scope, and start the existing reauthentication flow when
assurance is insufficient. Preflight is advisory — ownership, live authority,
delegation, and transaction checks stay on the server, and a successful
authentication never replays the pending write automatically.

## Pagination

List fields use pointer pagination with a stable ordering and a unique
tie-breaker (the entity's Global ID or a composite cursor):

| Argument | Meaning |
| --- | --- |
| `first` + `after` | forward pagination from an exclusive cursor |
| `last` + `before` | backward pagination from an exclusive cursor |
| `orderBy` | supports the field's documented sort keys; the tie-breaker makes the order total |

`first` and `last` are validated to at least `1`, with a page cap of `100`
(most list fields declare `1..=100` directly). The session listing compares the
requested size with the configured `graphql.max_page_size` (default `100`) and
rejects anything larger with a field error naming the limit. `pageInfo` reports
accurate `hasNextPage`/`hasPreviousPage` in both directions. `totalCount` covers
the full authorized filter for the parent operation, not just the cursor-bounded
page; it is computed only when selected, and shares the parent's requirements. A
total count is not a cursor: it cannot address an unvisited page.

## Account and dashboard fields

Three field families carry behaviour that is worth noting explicitly.

**Account preferences.** `updateProfile(input: { zoneInfo })` stores the preferred
IANA time zone and `account.zoneInfo` reads it back. Omitting the field preserves
the stored value; an explicit null or empty string clears it, so interfaces
follow the browser again. Invalid identifiers return a localized `zoneInfo` field
error. The value is exported as the standard `profile` claim `zoneinfo`, so a
client that requests `profile` receives it without an extra UserInfo call. Time
zone changes affect presentation and calendar boundaries, not elapsed durations
or date-only values such as birthdays.

**Account self-service reads.** `account`, `accountGroups`, `accountRoles`, and
`accountPermissions` require a user principal and only `self.read` (no
management scopes or management-guarded admin fields such as `User.version`,
audit metadata, or revoked grant history). `account` returns the authenticated
user's own `User` fields, including standard profile, phone, and postal address
fields. `accountGroups` lists the user's active memberships in enabled
groups ordered by join time. `accountRoles` lists active enabled
roles held directly or inherited through active groups, with optional `source`
(`DIRECT` / `GROUP`) filtering. `accountPermissions` lists active effective
permissions across enabled API resources or filtered to an optional `resourceId`
and optional `source`, preserving direct and group-derived provenance without
duplicating permission rows. All three collections use bidirectional Relay
pagination with lazy `totalCount`. The Account Center queries
`effectivePermissions { requestableScopes effectiveScopes }` (requiring only an
authenticated session) and evaluates `hasManagementAccess` in
`@identity/graphql-access` against executable schema metadata together with the
configured Console URL to decide whether to show the Console menu entry.
`accountEmailVerification` reports whether the instance can send verification
email and the link in progress. `updateEmail` returns the link sent to a new
address in `verification` (the address itself changes only once it is
followed), and `sendEmailVerification` and `cancelEmailVerification` resend or
withdraw it; see
[email address verification](authentication-flows.md#email-address-verification).
Administrators set `emailVerified` through `updateUser`.

**Dashboard aggregates.** `instanceOverview` returns real instance aggregates,
each loaded only after its own authorization check, so a missing permission or a
failed aggregate stays absent instead of becoming zero and does not discard
another permitted result. `users(timeZone:)` returns exactly seven ascending
local calendar dates ending with the local day that contains `generatedAt`; the
window starts at the first valid local instant six days earlier, so a
daylight-saving gap or an ambiguous midnight does not shift a bucket, and the
upper bound is exclusive to leave out rows created after the snapshot. Active
sessions exclude revoked, expired, and unavailable-account sessions, and do not
mean that a device is online. Aggregate reads produce query spans, not
security-change audit facts.

**Pseudonym conversion.** `generatePseudonyms(input: {id})` returns the
pseudonyms of a user or session under every pseudonymization key that is not
revoked; `resolvePseudonym(input: {pseudonym})` returns the matching user or
session, or a null `subjectId` when none exists any more. Both require
`pseudonym.convert`, and are mutations because each disclosed conversion is
audited. See [Pseudonyms in telemetry](security.md#pseudonyms-in-telemetry).

**Audit log queries.** `auditEvents(category:query:timeZone:orderBy:first:after:last:before:)`
and `auditEvent(id:)` require `audit.read` (`AAL2`). Every
enumerable attribute of `AuditEvent` — `category`, `action`, `outcome`,
`failureReason`, actor and target kinds, `authMethods`, and changed `field`s —
is a GraphQL enum, so the schema is the action catalog. `category` selects one
audit log. `query` accepts the server-parsed Lucene filter DSL (up to 2048
characters, nesting depth 16, and 64 leaf clauses) over fields named after
`AuditEvent`; enumerated values are the enum names in any letter case
(`action:role_update`, `action:ROLE_*`), and unknown values are rejected.
The grammar is the Console query input's (`packages/lucene-input`): `AND`/`&&`,
`OR`/`||`, `NOT`/`!` and a range's `TO` match in any letter case; clauses side
by side (separated by whitespace) must all match and bind more loosely than `OR` (`a b OR c` is
`a AND (b OR c)`); field groups (`occurredAt:(>=now-7d AND <now)`) also carry
comparisons and ranges; ranges are inclusive `[from TO to]`; phrases take `"` or
`'`, and a backslash makes the next character literal (`a\*`). The input
also recognizes `+`/`-` prefixes, `{a TO b}` ranges, `/regex/`, `~` and `^`;
audit queries reject them, and the Console query bar marks them through the
input's `disabledSyntax`. Both sides run the cases in
`packages/lucene-input/src/lib/grammar-cases.json`.
`occurredAt` bare dates and multi-step calendar math (`now-1d+2h/d`) resolve against
`timeZone` (default `UTC`). Encrypted cursors bind the category, normalized query, time zone, sort
order, and initial `snapshot_at` timestamp so relative ranges such as `now-24h`
stay consistent across pages. `AuditActor.user` and `AuditActor.client` carry
separate `@access` guards (`user.read` and `client.read`)
and are batch preloaded only when selected and permitted; `AuditActor.label`
keeps the recorded name for callers without those scopes. Validation failures
return typed localized codes `30000`–`30014` attached to `query` / `timeZone` /
pagination fields.

## Limits

| Setting | Default | Enforced by |
| --- | --- | --- |
| `graphql.max_depth` | `15` | admits the canonical 13-level introspection document; deeper documents fail |
| `graphql.max_complexity` | `3000` | admits a full page of the heaviest Console list query |
| `graphql.max_page_size` | `100` | configured page cap used by list resolvers (session listing rejects larger requests) |
| `graphql.timeout_secs` | `10` | per-request timeout |
| alias budget | `max_complexity` | counts aliased selections to bound response amplification |

Over-limit documents report `28110` (too deep) or `28111` (too complex) with the
configured limit, rather than the generic invalid-request `28100`.

## Errors

Responses use a single envelope:

```json
{
  "errors": [{
    "message": "localized text",
    "path": ["users"],
    "extensions": { "code": 28100, "kind": "validation", "requestId": "…", "traceId": "…" }
  }],
  "extensions": { "requestId": "…", "traceId": "…" }
}
```

- `code` is always a stable numeric catalog key from
  `graphql/error-catalog.json` (the catalog also carries the `E<code>` fluent
  key and the defining `group`/`name`); messages are localized to the request
  language and never expose internal details. `pnpm errors:catalog` also
  generates the named constants in `@identity/graphql-access`, so frontends
  compare against `AuthErrorCode.LoginExpired` rather than a bare number.
- `challenge`, when present, says what the caller can do to be allowed, using
  the bearer token error codes:
  `{ "error": "insufficient_user_authentication", "acrValues"?, "maxAge"? }`
  (RFC 9470; also sent as `WWW-Authenticate` with HTTP 401) or
  `{ "error": "insufficient_scope", "scopes": [...] }` (RFC 6750).
- `kind` groups codes into `validation`, `conflict`, `forbidden`, `not_found`,
  `unauthorized`, `gone`, `rate_limit`, and `internal`.
- `requestId` always correlates with `x-request-id` on the response and with
  audit facts. `traceId` appears only when a trusted trace context exists; it is
  never fabricated.
- Field-level validation failures appear in `extensions` of the corresponding
  error so clients can attach them to inputs. Application code names fields
  in snake_case (`expected_version`); every transport reports the
  lowerCamelCase input spelling (`expectedVersion`).
- Guards and transactional authentication checks return the same standard
  authentication challenge, which is what lets a client complete MFA in the
  existing browser popup and continue.

## Management scope catalog

These 35 scopes of `urn:identity:graphql` are defined by the server and regenerated into
`graphql/management-scopes.json`. `authentication` is the human requirement;
`machine` indicates whether client-credentials tokens may use the scope, always
subject to the client's live granted-scope ceiling.

| Scope | Authentication | Machine |
| --- | --- | --- |
| `audit.read` | AAL2 | yes |
| `pseudonym.convert` | RECENT_AAL2 | no |
| `user.read` | AAL2 | yes |
| `user.write` | AAL2 | yes |
| `session.read` | AAL2 | yes |
| `client.read` | AAL2 | yes |
| `client.write` | AAL2 | yes |
| `client.delete` | RECENT_AAL2 | no |
| `client_credential.read` | AAL2 | yes |
| `client_credential.write` | RECENT_AAL2 | no |
| `client_credential.revoke` | RECENT_AAL2 | no |
| `resource.read` | AAL2 | yes |
| `resource.write` | AAL2 | yes |
| `scope.read` | AAL2 | yes |
| `scope.write` | AAL2 | yes |
| `setting.read` | AAL2 | yes |
| `setting.protocol.write` | RECENT_AAL2 | no |
| `setting.authentication.write` | RECENT_AAL2 | no |
| `setting.session.write` | RECENT_AAL2 | no |
| `setting.email.read` | AAL2 | yes |
| `setting.email.write` | RECENT_AAL2 | no |
| `setting.email_template.write` | RECENT_AAL2 | no |
| `key.read` | AAL2 | yes |
| `key.write` | RECENT_AAL2 | no |
| `key.revoke` | RECENT_AAL2 | no |
| `role.read` | AAL2 | yes |
| `role.write` | RECENT_AAL2 | no |
| `role_assignment.read` | AAL2 | yes |
| `role_assignment.write` | RECENT_AAL2 | no |
| `group.read` | AAL2 | yes |
| `group.write` | RECENT_AAL2 | no |
| `group.delete` | RECENT_AAL2 | no |
| `group_member.read` | AAL2 | yes |
| `group_member.write` | RECENT_AAL2 | no |
| `permission.delegate` | RECENT_AAL2 | no |

Read scopes read; write scopes change the definition or relationship. There is
no implicit read inheritance from a write scope, and no wildcard management
grant. Built-in roles are combinations of these exact entries; see
[Built-in definitions](authorization.md#built-in-definitions).

`setting.read` covers the general, protocol, authentication and session settings
returned by `instanceSettings`. Email delivery, policy and templates are read
through `emailSettings` with `setting.email.read`. Each write scope changes only
its own section: `setting.email.write` covers delivery, policy and
`sendTestEmail`, while `setting.email_template.write` covers templates and
`sendTestEmailTemplate`.

## Generated artifacts

The executable schema is the source of truth. Do not hand-edit exports.

| Artifact | Regenerate | Verify |
| --- | --- | --- |
| `graphql/schema.graphql` | `pnpm graphql:schema` | `pnpm graphql:check` |
| `graphql/management-scopes.json` | `pnpm scopes:catalog` | `pnpm scopes:check` |
| `graphql/error-catalog.json` | `pnpm errors:catalog` | `pnpm errors:check` |
| Console operation types | `pnpm graphql:codegen` | `pnpm typecheck:console` |
| Generated access metadata | `pnpm graphql:access` | `pnpm graphql:access:check` |

`pnpm graphql:schema` also regenerates the shared `@identity/graphql-access`
metadata from the SDL, because standard introspection does not expose custom
directives.

## Related pages

- [Authorization model](authorization.md) — principals, effective permissions,
  delegation, recovery, credential authority.
- [Protocol reference](protocol.md) — OAuth/OIDC endpoints, client policy,
  resource indicators, PAR.
- [Security](security.md) — password policy, MFA, sessions, browser windows.
