# Project Guide

## Architecture and Domain Language

- Identity is a self-hosted OAuth 2.0 authorization server and OpenID Connect provider. Preserve protocol behavior alongside account self-service and instance management.
- Use `docs/README.md` as the reference documentation index, including domain terminology. Update affected pages when concepts, invariants, or user-visible behavior change; treat executable code as authoritative over older notes.
- Keep Rust workspace boundaries strict: `src/domain` defines models, invariants, and repository ports; `src/application` coordinates use cases; `src/infrastructure` implements persistence and external services; `src/web` handles HTTP/GraphQL transport; `src/boot` and the root binary compose startup and lifecycle. Domain and application code must not depend on infrastructure, web, transport types, or SeaORM entities.
- Organize backend and frontend code by functional module. Keep `src/application` top-level modules as directories (`Cargo.toml` and `mod.rs` only at top level; no single-file top-level modules).
- Manage runtime settings as section-based `SettingSection`s. Each section and the service that edits it belong to the module that uses them (`authentication/settings`, `openid_connect/settings`, `email/settings.rs` with `email/management`, `install/settings.rs`), and every section is registered in `src/application/setting/sections.rs`. `src/application/setting` holds only what they share: binding, live `Setting<T>` handles, instance addresses, the composed read, and `SettingsEditor`, which writes one versioned and audited `SettingGroup` at a time. Keep group names stable; versions and audit targets derive from them. `src/infrastructure/settings` owns `SettingRegistry`, incremental `updated_at` sync with periodic full reconcile, and lock-free `Setting<T>` slots. Inject scoped `Setting<T>` handles (or grouped runtime structs) instead of a whole-bag settings source, keep `SettingsSnapshot` scoped to transactional management and tests, and keep `InstanceSettingRepository` generic over raw setting rows. Use `ReloadableCache<T>` and `SettingsRefresher` for reloadable runtime caches.

## API Contracts, Pagination, and Authentication

- Use the single `/graphql` endpoint for account self-service and instance management, with flat functional queries and explicitly named mutations in `src/web/graphql/schema/modules` (no `viewer` or `management` wrapper namespaces). Preserve OAuth/OIDC protocol and login-interaction endpoints; do not add parallel REST management APIs.
- Use `async-graphql` validators and guards for transport validation and admission; keep application/domain and transactional repository checks authoritative for business invariants, ownership, and live authorization.
- Declare required scopes, principal restrictions, assurance, and freshness through `@access` directives (including protected nested fields), derived from the same policies as enforcement. Console and Login share `packages/graphql-access` for preflight; do not maintain separate frontend permission/freshness tables.
- Use Relay pagination (`first`/`after`, `last`/`before`, stable ordering with unique tie-breaker, accurate `pageInfo` in both directions) built on the unified model in `src/domain/pagination.rs` (`Page<T, C>`, `PageItem<T, C>`, `Cursor<K>`, `cursor_kind`, `VersionedPage<P, V>`) and `src/application/pagination` (`PreparedPage`, `paginate`, `paginate_versioned`). Do not add parallel page/edge types or per-module cursor codecs.
- In GraphQL, declare and convert connections with `PagedConnection`, `TotalConnection`, `PageConnectionExt` (`into_connection`, `into_total_connection`, `into_edge_connection`), and `define_connection!` (`named`, `flat`, `simple_edge`) in `src/web/graphql/schema/connection.rs`. Keep `totalCount` lazy via look-ahead.
- Start reauthentication only when current authentication fails the requirement, reusing the existing session and identity hint where possible. Omit `prompt` for ordinary login; use `prompt=select_account` for explicit account switching.
- Treat MFA as an authentication-stage invariant (password is not an alternative once MFA starts); assurance and freshness are separate requirements.
- Reauthentication uses a browser popup, never an embedded iframe. Validate callback origin, state, window, and subject; reject stale sessions, preserve form drafts on cancellation, and do not auto-replay mutations after reauthentication.
- Keep issuer, Login, and Console public addresses independently configurable via settings. Keep the internal workload listener private and authenticated; never expose workload credentials to browser code.

## Authorization Model

- A user is one identity for both ordinary access and instance administration; administrative capability comes from live effective permissions, not an account type or role name.
- Users receive roles directly or via group membership; groups receive permissions via roles. Preserve all effective permission sources when evaluating or displaying access.
- Scope definitions belong to an API resource via `scope.resource_id` (protocol/identity scopes may have no resource); client scope assignments and role permissions reference the same definitions.
- Client-credentials access represents the client itself; user access additionally depends on the user's live effective permissions. Enforce resource/audience, client-allowed scope, token scope, and authentication requirements together; consent does not create permissions.
- Use singular resource segments in scope codes (`user.read`, `group.write`) without a service prefix; `self.*` is reserved for self-service. A code has meaning only within its resource, so parse scopes with `ScopeSet::parse_for_resources` whenever the target is known. Explicit `.*` selectors match registered descendants only, and `*` matches every scope of the resource; both stay within the client's ceiling and exclude protocol scopes. Exact codes never grant prefixes implicitly.
- Protect built-in groups, roles, and scopes via `built_in`, never by display name or extra machine keys; manage built-in group membership separately from immutable definitions.
- Custom roles may reference built-in scopes. Enforce the actor's delegation ceiling and explicit permission-delegation capability when editing roles or groups.
- Preserve the last recoverable authorization administrator under concurrent changes based on actual access and credentials.
- `version` is a UUID used solely for optimistic locking (compare submitted version and replace on change, never as proof of authority).
- A credential's authority is always live: its own scope, within the client's current ceiling, within the user's current effective permissions. Never store or compare authority fingerprints or snapshots on credentials; removed permissions stop working at once, restored ones return, and refresh re-evaluates the scope without exceeding the grant.
- Security events (account disablement, password or sign-in credential changes, session revocation, client disablement, security settings or credential revocation, and code or refresh-token replay) withdraw issued credentials permanently. Role, group, permission, scope, and resource changes do not.
- Reject a credential on `revoked_at` alone. The `_authority_withdrawn` marker in artifact `data` only records why it was revoked and stops a successor being issued from an already consumed code or refresh token.

## Persistence, Migrations, and Audit

- Follow `migration/AGENTS.md` for migrations (one table per migration, action-based names, SeaORM/SeaQuery builders, `DeriveIden`; avoid raw SQL where builders suffice).
- For undeployed features, put the final schema in initial migrations and update seed code rather than adding dev-only upgrade steps; preserve deployed migration identities and upgrade paths.
- Keep business rules, authorization calculations, and audit writes in Rust, not database functions or triggers. Seed preset data via `src/infrastructure/database/seed` idempotently without restoring revoked user grants.
- Use foreign keys and dependent-row lifecycles to prevent dangling references. The one exception is `secret`. Owners reference a secret through `{"secret_ref": ...}` in their JSON and the relation is polymorphic over (`owner_kind`, `owner_oid`, `purpose`). The owner repository writes and deletes the secret in the transaction that changes the owner. The sealed ciphertext is bound to that owner and purpose, and `count_unowned` checks for orphans.
- Persist semantic security audit records with a stable `oid` in the same transaction as the business change; audit failure must roll back the change.

## Frontend and Presentation

- `apps/login` owns sign-in, consent, installation, and account self-service; `apps/console` is a static instance-management frontend that links to the account center rather than reimplementing personal account management.
- Use TanStack file/folder routes and functional module folders so route files compose module behavior.
- Use shadcn components (Base UI) from the external `@unrealshadow/ui-kit` package (`@unrealshadow/ui-kit/components/*`, `@unrealshadow/ui-kit/styles.css`); add or change shared components in the ui-kit repository and publish a new version instead of vendoring them here. Feed the kit's built-in texts through `UiLabelsProvider` from the app's locale catalogs. Follow global theme and radius tokens.
- Login's sign-in flow (identifier, password, OTP, recovery code, consent, device, sign-out, appearance) must work without JavaScript, except passkeys (the installer may use JS). Keep native `<form method="post">` and native inputs as the submission source.
- Reuse the ui-kit date picker, data table, and action dropdown with application locale/time-zone adapters; keep row actions, authorization checks, and confirmation dialogs in functional modules with dialog state mounted outside dropdown menus.
- Use layout-matched skeletons for page/tab loading and row-only skeletons when refreshing tables (keeping headers, controls, counts, and pagination mounted and disabling duplicate requests until completion). Keep empty states concise without placeholder filler labels.

## Localization, Errors, and Observability

- Localize all pages, controls, validation messages, empty/loading states, and user-visible backend errors in English and Simplified Chinese; never surface raw internal or library errors.
- Keep `name`/`description` as independent defaults (default `name` required) and `names`/`descriptions` as optional locale-to-text maps; never add `default_locale` to role, group, or permission definitions.
- Follow the authenticated user's locale, theme, and time-zone preferences (falling back to browser language and system time zone). Apply time zone to timestamps and calendar-day filters/aggregates without shifting date-only values or durations.
- Keep Chinese explanatory Console and Login copy concise. Omit the trailing full stop on a single sentence; text of two or more sentences ends with one. Use ` - ` as the title separator.
- Extend typed application error catalogs and localized transport mapping; preserve structured field errors and real request/trace correlation without fabricating backend IDs for frontend preflight failures.
- Add structured spans and diagnostics through the existing observability stack; keep credentials, tokens, passwords, MFA secrets, and sensitive payloads out of logs and traces.

## Testing Boundaries

- Put unit tests in `src/` and integration tests in repository-root `tests/` (following `tests/README.md`; never mount `tests/` back into `src/` via `#[path]`). Classify by the boundary exercised, not by mocks: tests isolating a service with mock/fake dependencies are unit tests, while composed request flows and real database, network, filesystem, or telemetry interactions belong in `tests/`.
- Test observable behavior, failure recovery, concurrency, and security boundaries. Avoid tests that restate constants, count catalog entries, test trivial getters, or snapshot migration SQL text.
- Run verification matching the changed boundary. Mock-based unit tests do not establish protocol or database correctness; report any unverified runtime behavior explicitly.

## Contracts, Validation, and Working Data

- Treat executable schema and backend catalogs as the source of truth; regenerate with `pnpm graphql:schema`, `pnpm errors:catalog`, `pnpm scopes:catalog`, and `pnpm graphql:codegen`, and verify with the matching `pnpm *:check` scripts. Never hand-edit generated SDL, access metadata, or client types.
- Run affected checks such as `cargo fmt --all -- --check`, `cargo test --workspace --lib`, `pnpm typecheck:console`, and the relevant integration suites in `tests/README.md`.
- The user's test database is the one configured in root `.env`. Read it without exposing credentials, keep test data isolated and cleaned up, and never substitute or reset it without authorization.
- Keep private plans, black-box reports, credentials, and local verification artifacts out of commits, and never introduce reference identity-provider product names into committed files.
