import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { buildSchema, parse, validate } from 'graphql'
import { hasManagementAccess } from './capabilities'
import { preflightOperation as evaluateOperation } from './preflight'
import { schemaMetadata } from './schema'
import type { SchemaMetadata } from './types'

const schema = buildSchema(readFileSync(new URL('../../../graphql/schema.graphql', import.meta.url), 'utf8'))

function preflightOperation(...args: Parameters<typeof evaluateOperation>) {
  expect(validate(schema, parse(args[0]))).toEqual([])
  return evaluateOperation(...args)
}

const now = 1_800_000_000
const user = { user: true, acr: 'aal2', authTime: now, now }

describe('executable schema access contract', () => {
  it('prechecks a real management write before submission', () => {
    const decision = preflightOperation('mutation { createGroup(input: {name: "Readers", names: [{locale: "en-US", value: "Readers"}]}) { groupId } }', {}, {
      ...user, scopes: ['group.write'], authTime: now - 301,
    })
    expect(decision).toMatchObject({ status: 'reauthentication', acrValues: 'aal2', maxAge: 300 })
  })

  it('includes guarded payload fields as well as the mutation itself', () => {
    const decision = preflightOperation('mutation { createUser(input: {username: "reader", email: "reader@example.test", password: "Example test password"}) { user { id version } } }', {}, {
      ...user, scopes: ['user.write'],
    })
    expect(decision.status).toBe('forbidden')
    expect(decision.requiredScopes).toContain('user.read')
  })

  it('uses real operation variables for optional overview fields', () => {
    const query = 'query Overview($users: Boolean!) { instanceOverview { users @include(if: $users) { total } generatedAt } }'
    expect(preflightOperation(query, { users: false }, { ...user, scopes: [] }).status).toBe('allowed')
    expect(preflightOperation(query, { users: true }, { ...user, scopes: [] }).status).toBe('forbidden')
  })

  it('publishes and evaluates the account-dependent elevated time window', () => {
    const query = 'mutation { prepareMfaManagement }'
    expect(preflightOperation(query, {}, { ...user, scopes: ['self.write'], authTime: now - 1000, mfaEnabled: true }).status).toBe('allowed')
    expect(preflightOperation(query, {}, { ...user, scopes: ['self.write'], authTime: now - 1000, mfaEnabled: false })).toMatchObject({ status: 'reauthentication', maxAge: 300 })
  })

  it('does not accept an unrelated ACR merely containing an aal2 substring', () => {
    expect(preflightOperation('query { users { edges { node { id } } } }', {}, {
      ...user, acr: 'not-aal2', scopes: ['user.read'],
    }).status).toBe('reauthentication')
  })

  it('keeps human assurance requirements separate from allowed machine grants', () => {
    expect(preflightOperation('query { users { edges { node { id } } } }', {}, {
      user: false, scopes: ['user.read'], now,
    }).status).toBe('allowed')
    expect(preflightOperation('query { account { id } }', {}, {
      user: false, scopes: ['self.read'], now,
    }).status).toBe('forbidden')
  })

  it('does not infer a longer ordinary window from unknown factor state', () => {
    expect(preflightOperation('mutation { prepareMfaManagement }', {}, {
      ...user, scopes: ['self.write'], authTime: now - 1000,
    }).status).toBe('unknown')
    expect(preflightOperation('mutation { updateUsername(input: {username: "reader"}) { user { id } } }', {}, {
      scopes: ['self.write'], user: true, authTime: now, now,
    }).status).toBe('reauthentication')
  })

  it('keeps the ordinary MFA preference change free of freshness requirements', () => {
    expect(preflightOperation('mutation { updatePreferredMfaMethod(method: PASSKEY) }', {}, {
      ...user, acr: 'aal1', authTime: now - 10000, scopes: ['self.write'],
    }).status).toBe('allowed')
  })
})

describe('hasManagementAccess', () => {
  it('returns false when permissions are missing or empty', () => {
    expect(hasManagementAccess(undefined)).toBe(false)
    expect(hasManagementAccess(null)).toBe(false)
    expect(hasManagementAccess({})).toBe(false)
    expect(hasManagementAccess({ requestableScopes: [], effectiveScopes: [] })).toBe(false)
  })

  it('ignores self-service scopes even when paired with ACCOUNT_SECURITY runtime policies', () => {
    expect(
      hasManagementAccess({
        requestableScopes: [],
        effectiveScopes: [
          'self.read',
          'self.write',
          'self.session.read',
          'self.session.revoke',
          'self.password.change',
        ],
      }),
    ).toBe(false)
  })

  it('returns true when any schema-exposed management scope is in requestableScopes regardless of AAL1 effectiveScopes', () => {
    for (const scope of [
      'user.read',
      'session.read',
      'role.write',
    ]) {
      expect(
        hasManagementAccess({
          requestableScopes: [scope],
          effectiveScopes: ['self.read', 'self.write'],
        }),
      ).toBe(true)
    }
  })

  it('returns true when a schema-exposed management scope is in effectiveScopes', () => {
    expect(
      hasManagementAccess({
        requestableScopes: [],
        effectiveScopes: ['group.read'],
      }),
    ).toBe(true)
  })

  it('returns false when only unexposed management scopes are granted', () => {
    expect(
      hasManagementAccess({
        requestableScopes: ['permission.delegate'],
        effectiveScopes: ['permission.delegate'],
      }),
    ).toBe(false)
  })

  it('requires every scope declared on a multi-scope management field', () => {
    const rotateAndRevokeKey = schemaMetadata.types.MutationRoot?.fields.rotateAndRevokeKey
    expect(rotateAndRevokeKey).toBeDefined()
    const keyOnlySchema: SchemaMetadata = {
      queryTypeName: 'QueryRoot',
      mutationTypeName: 'MutationRoot',
      types: {
        QueryRoot: { kind: 'OBJECT', interfaces: [], possibleTypes: [], fields: {} },
        MutationRoot: {
          kind: 'OBJECT',
          interfaces: [],
          possibleTypes: [],
          fields: {
            rotateAndRevokeKey: rotateAndRevokeKey!,
          },
        },
      },
    }

    expect(
      hasManagementAccess(
        { requestableScopes: ['key.write'], effectiveScopes: [] },
        keyOnlySchema,
      ),
    ).toBe(false)
    expect(
      hasManagementAccess(
        { requestableScopes: ['key.write', 'key.revoke'], effectiveScopes: [] },
        keyOnlySchema,
      ),
    ).toBe(true)
  })
})
