// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { scopeMatches, validScopeSelector } from './scope-pattern'

describe('scope selectors', () => {
  it('matches descendants at any prefix depth without crossing boundaries', () => {
    expect(scopeMatches('*', 'user.read')).toBe(true)
    expect(scopeMatches('user.*', 'user.profile.read')).toBe(true)
    expect(scopeMatches('user.*', 'user.write')).toBe(true)
    expect(scopeMatches('self.*', 'self.session.revoke')).toBe(true)
    expect(scopeMatches('user.*', 'user2.read')).toBe(false)
    expect(scopeMatches('user.*', 'user')).toBe(false)
    expect(scopeMatches('user', 'user.read')).toBe(false)
    expect(scopeMatches('user.write', 'user.read')).toBe(false)
  })
  it('rejects malformed or embedded wildcard selectors', () => {
    for (const value of ['**', 'user*', 'user.*.read', 'user..*', '.user.*']) {
      expect(validScopeSelector(value)).toBe(false)
    }
    expect(validScopeSelector('*')).toBe(true)
    expect(validScopeSelector('user.profile.*')).toBe(true)
  })
})
