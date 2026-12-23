import { useMemo } from 'react'

import { keyScope, type KeyScope } from '#/lib/key-scope'
import { useWorkspace } from '#/lib/workspace'

/** What the signed-in user may do with instance keys. */
export function useKeyAccess(): { scope: KeyScope; permissionsPending: boolean } {
  const workspace = useWorkspace()
  const permissions = workspace.data?.effectivePermissions
  return {
    scope: useMemo(() => keyScope(permissions), [permissions]),
    permissionsPending:
      !permissions && (workspace.status === 'idle' || workspace.status === 'loading'),
  }
}
