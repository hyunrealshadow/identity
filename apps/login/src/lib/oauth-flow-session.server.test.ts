import { beforeEach, expect, it, vi } from 'vitest'

const jar = vi.hoisted(() => new Map<string, string>())

vi.mock('@tanstack/react-start/server', () => ({
  getCookie: (name: string) => jar.get(name),
  getCookies: () => Object.fromEntries(jar),
  setCookie: (name: string, value: string) => void jar.set(name, value),
  deleteCookie: (name: string) => void jar.delete(name),
}))
vi.mock('./runtime-config.server', () => ({ loadSessionSecret: async () => 'secret' }))

import { openOAuthFlowSession, useOAuthFlowSession } from './oauth-session.server'

async function open(state: string, startedAt: number) {
  const flow = await openOAuthFlowSession(state)
  flow.update({
    state, verifier: `verifier-${state}`, mode: 'signin', started_at: startedAt, return_to: '/',
  })
}

beforeEach(() => jar.clear())

it('keeps the flows of several tabs apart', async () => {
  await open('tab-one', 1)
  await open('tab-two', 2)
  expect((await useOAuthFlowSession('tab-one')).data.verifier).toBe('verifier-tab-one')
  expect((await useOAuthFlowSession('tab-two')).data.verifier).toBe('verifier-tab-two')

  ;(await useOAuthFlowSession('tab-one')).clear()
  expect((await useOAuthFlowSession('tab-two')).data.verifier).toBe('verifier-tab-two')
  expect((await useOAuthFlowSession('unknown')).data).toEqual({})
})

it('drops the oldest abandoned flows so cookies stay bounded', async () => {
  for (let index = 0; index < 12; index += 1) await open(`state-${index}`, index)
  expect(jar.size).toBe(5)
  expect((await useOAuthFlowSession('state-11')).data.state).toBe('state-11')
  expect((await useOAuthFlowSession('state-7')).data.state).toBe('state-7')
  expect((await useOAuthFlowSession('state-6')).data).toEqual({})
})
