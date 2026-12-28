import { Alert, AlertDescription, AlertTitle } from '@unrealshadow/ui-kit/components/alert'
import { Button } from '@unrealshadow/ui-kit/components/button'
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from '@unrealshadow/ui-kit/components/empty'
import { Spinner } from '@unrealshadow/ui-kit/components/spinner'
import { CircleAlert, TriangleAlert } from 'lucide-react'
import type { ReactNode } from 'react'

import { ErrorDetails } from '#/components/error-details'
import { RequestCorrelation } from '#/components/request-correlation'
import type { GraphQLIssue } from '#/lib/graphql/transport'
import { useTranslator, type MessageKey } from '#/lib/i18n'

export type AsyncStateKind =
  | 'loading'
  | 'error'
  | 'unauthorized'
  | 'forbidden'
  | 'notFound'
  | 'empty'
  | 'partial'

const defaultTitles: Partial<Record<AsyncStateKind, MessageKey>> = {
  loading: 'loading',
  error: 'errorTitle',
  unauthorized: 'unauthorizedTitle',
  forbidden: 'forbiddenTitle',
  notFound: 'notFoundTitle',
  partial: 'partialTitle',
}

const defaultDescriptions: Partial<Record<AsyncStateKind, MessageKey>> = {
  error: 'errorDescriptionFallback',
  unauthorized: 'unauthorizedDescription',
  forbidden: 'forbiddenDescription',
  notFound: 'notFoundDescription',
  partial: 'partialDescription',
}

export function AsyncState({
  kind,
  title,
  description,
  requestId,
  traceId,
  issues,
  onRetry,
  action,
  compact = false,
}: {
  kind: AsyncStateKind
  title?: string
  description?: string
  requestId?: string
  traceId?: string
  issues?: ReadonlyArray<GraphQLIssue>
  onRetry?: () => void
  action?: ReactNode
  compact?: boolean
}) {
  const t = useTranslator()
  const resolvedTitle = title ?? t(defaultTitles[kind] ?? 'errorTitle')
  const resolvedDescription =
    description ??
    (defaultDescriptions[kind]
      ? t(defaultDescriptions[kind] as MessageKey)
      : undefined)

  if (kind === 'loading') {
    return (
      <div
        className={`flex flex-col items-center justify-center gap-3 rounded-lg border border-border bg-card text-center ${compact ? 'p-6' : 'p-10'}`}
        role="status"
        aria-live="polite"
        aria-label={resolvedTitle}
      >
        <Spinner aria-label={t('loading')} />
        <p className="text-sm font-medium">{resolvedTitle}</p>
        {resolvedDescription ? (
          <p className="max-w-md text-sm text-muted-foreground">{resolvedDescription}</p>
        ) : null}
      </div>
    )
  }

  if (kind === 'empty') {
    return (
      <Empty
        data-slot="async-state"
        className={
          compact
            ? 'gap-2 px-4 py-6'
            : 'rounded-lg border border-solid border-border bg-card p-8'
        }
      >
        <EmptyHeader className="max-w-md gap-1.5">
          <EmptyTitle
            className={
              compact
                ? 'text-sm font-normal text-muted-foreground'
                : 'text-sm font-semibold'
            }
          >
            {resolvedTitle}
          </EmptyTitle>
          {resolvedDescription ? (
            <EmptyDescription>{resolvedDescription}</EmptyDescription>
          ) : null}
        </EmptyHeader>
        {action ? <EmptyContent>{action}</EmptyContent> : null}
      </Empty>
    )
  }

  const warning = kind === 'partial'

  return (
    <Alert variant={warning ? 'default' : 'destructive'} className={warning ? 'text-warning' : undefined}>
      {warning ? <TriangleAlert aria-hidden="true" /> : <CircleAlert aria-hidden="true" />}
      <AlertTitle>{resolvedTitle}</AlertTitle>
      {resolvedDescription ? (
        <AlertDescription>{resolvedDescription}</AlertDescription>
      ) : null}
      <RequestCorrelation requestId={requestId} traceId={traceId} />
      <ErrorDetails issues={issues} />
      {onRetry || action ? (
        <div className="col-span-full mt-3 flex flex-wrap gap-2">
          {onRetry ? (
            <Button size="sm" variant="outline" onClick={onRetry}>
              {t('retry')}
            </Button>
          ) : null}
          {action}
        </div>
      ) : null}
    </Alert>
  )
}
