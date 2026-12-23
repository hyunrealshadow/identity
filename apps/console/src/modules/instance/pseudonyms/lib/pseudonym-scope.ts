import { fieldAffordance } from '#/lib/graphql/affordances'
import type { EffectivePermissions } from '#/lib/workspace'

/** Whether the signed-in user may convert pseudonyms, in either direction. */
export function canConvertPseudonyms(permissions: EffectivePermissions | null | undefined) {
  return (
    fieldAffordance(permissions, 'mutation', 'generatePseudonyms') &&
    fieldAffordance(permissions, 'mutation', 'resolvePseudonym')
  )
}
