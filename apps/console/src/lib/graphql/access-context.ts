import { createContext } from 'react'
import type { RequestableAccess } from './preflight'

/** Advisory live eligibility, bound to the session that loaded it; never a token grant. */
export const RequestableAccessContext = createContext<RequestableAccess | null>(null)
