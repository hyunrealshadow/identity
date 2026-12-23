import { useNavigate } from '@tanstack/react-router'
import type { ReactNode } from 'react'

import { AsyncState } from '#/components/async-state'
import { RbacAccessRestricted } from '#/components/role-access'
import { failureDescriptionKey, failureTitleKey } from '#/lib/graphql/presentation'
import type { ConsoleQueryState } from '#/lib/graphql/use-console-query'
import { useTranslator, type MessageKey } from '#/lib/i18n'

/**
 * What a section shows instead of its content when its data cannot be read:
 * an access notice or the read failure. Null means render.
 */
export function useReadBlocker<T>({
  denied,
  query,
  title,
  description,
}: {
  /** The user lacks the read permission, and permissions have loaded. */
  denied: boolean
  query: ConsoleQueryState<T>
  title: MessageKey
  description: MessageKey
}): ReactNode | null {
  const t = useTranslator()
  const navigate = useNavigate()
  if (denied) {
    return (
      <RbacAccessRestricted
        title={title}
        description={description}
        onBack={() => void navigate({ to: '/' })}
        backLabel="goHome"
      />
    )
  }
  if (query.status === 'error') {
    return (
      <AsyncState
        kind={query.forbidden ? 'forbidden' : 'error'}
        title={t(failureTitleKey(query.failure, query.forbidden))}
        description={t(failureDescriptionKey(query.failure, query.forbidden))}
        requestId={query.requestId}
        traceId={query.traceId}
        issues={query.errors}
        onRetry={() => void query.refresh()}
      />
    )
  }
  return null
}
