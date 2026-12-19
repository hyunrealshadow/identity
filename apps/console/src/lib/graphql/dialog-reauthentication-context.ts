import { createContext } from 'react'

import type { ReauthenticationOptions } from '#/lib/auth/context'
import type { GraphQLStepUp } from './transport'

export const DialogReauthenticationContext = createContext<
  ((challenge?: GraphQLStepUp, options?: ReauthenticationOptions) => Promise<void>) | null
>(null)
