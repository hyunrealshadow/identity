import { createContext } from 'react'

import type { GraphQLStepUp } from '#/lib/graphql/transport'
import type { ReauthenticationOptions } from './context'

/**
 * What a step-up check needs from the authentication coordinator: starting
 * reauthentication, and learning when the popup attempt has finished.
 */
export interface ReauthenticationControl {
  requireReauthentication: (challenge?: GraphQLStepUp, options?: ReauthenticationOptions) => Promise<void>
  /** Settles once no popup reauthentication is in progress, whatever its outcome. */
  waitForReauthentication: () => Promise<void>
}

export const ReauthenticationControlContext = createContext<ReauthenticationControl | null>(null)
