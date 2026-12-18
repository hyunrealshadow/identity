import { describe, expect, it } from 'vitest'

import { advancedDraftFromClient } from './advanced-form'
import { settingsDraftFromClient } from './client-form'
import { predictClientWithdrawal } from './client-withdrawal'

const baseSettings = settingsDraftFromClient({
  platforms: [
    { platform: 'WEB', redirectUris: ['https://app.example.com/callback'] },
  ],
  postLogoutRedirectUris: [],
  grantTypes: ['AUTHORIZATION_CODE', 'REFRESH_TOKEN'],
  allowPublicClientFlow: false,
  requirePushedAuthorizationRequests: false,
  skipConsent: false,
  corsEnabled: false,
  oauthVersion: null,
  accessTokenFormat: null,
  includeScopedClaimsInIdToken: false,
  includeScopedClaimsInAccessToken: false,
})

const baseAdvanced = advancedDraftFromClient({
  frontchannelLogoutUri: null,
  frontchannelLogoutSessionRequired: false,
  backchannelLogoutUri: null,
  backchannelLogoutSessionRequired: false,
  logoUri: null,
  clientUri: null,
  policyUri: null,
  tosUri: null,
  contacts: [],
  subjectType: 'PUBLIC',
  sectorIdentifierUri: null,
  defaultMaxAge: null,
  requireAuthTime: false,
  defaultAcrValues: [],
  idTokenSignedResponseAlgs: [],
  accessTokenSignedResponseAlgs: [],
  idTokenEncryptedResponseAlgs: [],
  idTokenEncryptedResponseEncs: [],
  userinfoSignedResponseAlgs: [],
  userinfoEncryptedResponseAlgs: [],
  userinfoEncryptedResponseEncs: [],
  requestObjectSigningAlgs: [],
  requestObjectEncryptionAlgs: [],
  requestObjectEncryptionEncs: [],
  requestUris: [],
  tokenEndpointAuthSigningAlgs: [],
  initiateLoginUri: null,
})

describe('predictClientWithdrawal', () => {
  it('returns none for additive redirect URIs and logout or presentation settings', () => {
    const nextSettings = {
      ...baseSettings,
      webRedirectUris:
        'https://app.example.com/callback\nhttps://app.example.com/callback-2',
      postLogoutRedirectUris: 'https://app.example.com/logout',
      corsEnabled: true,
    }
    const nextAdvanced = {
      ...baseAdvanced,
      backchannelLogoutUri: 'https://app.example.com/backchannel',
      idTokenSignedResponseAlgs: ['PS256'],
    }
    expect(
      predictClientWithdrawal(baseSettings, nextSettings, baseAdvanced, nextAdvanced),
    ).toBe('none')
  })

  it('returns pending_flows when removing a redirect URI or tightening request rules', () => {
    const removedRedirect = {
      ...baseSettings,
      webRedirectUris: 'https://app.example.com/other',
    }
    expect(
      predictClientWithdrawal(baseSettings, removedRedirect, baseAdvanced, baseAdvanced),
    ).toBe('pending_flows')

    const tightenedRequest = {
      ...baseAdvanced,
      requestObjectSigningAlgs: ['RS256'],
    }
    expect(
      predictClientWithdrawal(baseSettings, baseSettings, baseAdvanced, tightenedRequest),
    ).toBe('pending_flows')
  })

  it('returns all when changing identity or token-endpoint auth boundary settings', () => {
    const changedSubject = {
      ...baseAdvanced,
      subjectType: 'PAIRWISE' as const,
    }
    expect(
      predictClientWithdrawal(baseSettings, baseSettings, baseAdvanced, changedSubject),
    ).toBe('all')

    const changedPublicFlow = {
      ...baseSettings,
      allowPublicClientFlow: true,
    }
    expect(
      predictClientWithdrawal(baseSettings, changedPublicFlow, baseAdvanced, baseAdvanced),
    ).toBe('all')

    const pairwiseNoSector = {
      ...baseAdvanced,
      subjectType: 'PAIRWISE' as const,
      sectorIdentifierUri: '',
    }
    const changedHostSettings = {
      ...baseSettings,
      webRedirectUris:
        'https://app.example.com/callback\nhttps://other.example.com/callback',
    }
    expect(
      predictClientWithdrawal(
        baseSettings,
        changedHostSettings,
        pairwiseNoSector,
        pairwiseNoSector,
      ),
    ).toBe('all')
  })
})
