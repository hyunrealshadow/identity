import { Badge } from '@unrealshadow/ui-kit/components/badge'
import { Button } from '@unrealshadow/ui-kit/components/button'
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@unrealshadow/ui-kit/components/collapsible'
import { Skeleton } from '@unrealshadow/ui-kit/components/skeleton'
import { cn } from '@unrealshadow/ui-kit/lib/utils'
import {
  AppWindow,
  ArrowRight,
  ChevronRight,
  Filter,
  Server,
  Shapes,
  ShieldQuestion,
  UserRound,
  X,
  type LucideIcon,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'

import { AsyncState } from '#/components/async-state'
import { CopyableValue } from '#/components/copy-button'
import { TextLink } from '#/components/text-link'
import type {
  AuditActorKind,
  AuditEventDetailQueryQuery,
  AuditEventFieldsFragment,
  AuditTargetKind,
} from '#/generated/graphql'
import { formatPreciseDateTime } from '#/lib/format'
import type { GraphQLIssue } from '#/lib/graphql/transport'
import { useLocale, useTranslator } from '#/lib/i18n'
import { resolveLocalizedText } from '#/lib/localized-metadata'
import { auditQueryValue } from '../lib/audit-catalog'
import {
  AUDIT_ACTOR_KIND_LABELS,
  AUDIT_AUTH_METHOD_LABELS,
  AUDIT_CATEGORY_LABELS,
  AUDIT_FIELD_LABELS,
  AUDIT_FIELD_VALUE_LABELS,
  AUDIT_TARGET_KIND_LABELS,
} from '../lib/audit-labels'
import { auditActorName, auditChangeValueText } from '../lib/audit-presentation'
import { auditSettingChanges } from '../lib/audit-settings'
import { AuditEventSentence, AuditOutcomeBadge } from './audit-event-parts'

type LoadedDetail = NonNullable<AuditEventDetailQueryQuery['auditEvent']>

/** A listed event, completed by the detail query once it loads. */
export type AuditEventDetail = AuditEventFieldsFragment &
  Partial<Pick<LoadedDetail, 'client' | 'device'>>

type Translate = ReturnType<typeof useTranslator>

const ACTOR_ICONS: Record<AuditActorKind, LucideIcon> = {
  USER: UserRound,
  CLIENT: AppWindow,
  SYSTEM: Server,
  ANONYMOUS: ShieldQuestion,
}

export function auditChangeCount(
  changes: AuditEventDetail['changes'],
  t: Translate,
): number {
  let count = 0
  for (const change of changes) {
    if (change.field === 'SETTINGS' && change.kind === 'VALUE') {
      count += Math.max(1, auditSettingChanges(change.oldValue, change.newValue, t).length)
    } else {
      count += 1
    }
  }
  return count
}

function targetLink(kind: AuditTargetKind, id: string, name: string): ReactNode {
  switch (kind) {
    case 'USER':
      return (
        <TextLink to="/users/$userId" params={{ userId: id }}>
          {name}
        </TextLink>
      )
    case 'CLIENT':
      return (
        <TextLink to="/clients/$clientId" params={{ clientId: id }}>
          {name}
        </TextLink>
      )
    case 'ROLE':
      return (
        <TextLink to="/roles/$roleId" params={{ roleId: id }}>
          {name}
        </TextLink>
      )
    case 'GROUP':
      return (
        <TextLink to="/groups/$groupId" params={{ groupId: id }}>
          {name}
        </TextLink>
      )
    case 'RESOURCE':
      return (
        <TextLink to="/resources/$resourceId" params={{ resourceId: id }}>
          {name}
        </TextLink>
      )
    default:
      return null
  }
}

/** A person, application, or system named by the event. */
function Party({
  icon: Icon,
  name,
  detail,
  link,
}: {
  icon: LucideIcon
  name: string
  detail?: string | null
  link?: ReactNode
}) {
  return (
    <div className="flex min-w-0 items-center gap-2">
      <span className="flex size-5 shrink-0 items-center justify-center rounded bg-muted">
        <Icon className="size-3 text-muted-foreground" aria-hidden="true" />
      </span>
      <div className="min-w-0">
        <div className="truncate font-medium">{link ?? name}</div>
        {detail ? <div className="truncate text-xs text-muted-foreground">{detail}</div> : null}
      </div>
    </div>
  )
}

function ActorParty({
  event,
  locale,
  t,
}: {
  event: AuditEventDetail
  locale: string
  t: Translate
}) {
  const { actor } = event
  const kind = t(AUDIT_ACTOR_KIND_LABELS[actor.kind])
  const name = auditActorName(event, locale, t)
  if (actor.user) {
    return (
      <Party
        icon={UserRound}
        name={name}
        detail={actor.user.email}
        link={
          <TextLink to="/users/$userId" params={{ userId: actor.user.id }}>
            {name}
          </TextLink>
        }
      />
    )
  }
  if (actor.client) {
    return (
      <Party
        icon={AppWindow}
        name={name}
        detail={kind}
        link={
          <TextLink to="/clients/$clientId" params={{ clientId: actor.client.id }}>
            {name}
          </TextLink>
        }
      />
    )
  }
  // A deleted account or a reader without access keeps the recorded name.
  return (
    <Party
      icon={ACTOR_ICONS[actor.kind]}
      name={name}
      detail={actor.label ? kind : actor.kind === 'ANONYMOUS' ? t('auditDetailAnonymousHint') : null}
    />
  )
}

function FilterFieldButton({
  label,
  onClick,
}: {
  label: string
  onClick: () => void
}) {
  return (
    <Button
      type="button"
      size="icon-xs"
      variant="ghost"
      className="shrink-0 text-muted-foreground hover:text-foreground"
      aria-label={label}
      title={label}
      onClick={onClick}
    >
      <Filter className="size-3" aria-hidden="true" />
    </Button>
  )
}

function MetadataItem({
  label,
  children,
}: {
  label: string
  children: ReactNode
}) {
  return (
    <div className="min-w-0 space-y-1">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="flex min-w-0 items-center gap-1.5 text-sm text-foreground">{children}</dd>
    </div>
  )
}

function ChangeValue({
  change,
  t,
}: {
  change: AuditEventDetail['changes'][number]
  t: Translate
}) {
  const empty = t('auditChangeEmpty')
  if (change.kind === 'REDACTED') {
    return <span className="text-muted-foreground">{t('auditChangeRedacted')}</span>
  }
  if (change.kind === 'SET') {
    const valueLabels = AUDIT_FIELD_VALUE_LABELS[change.field]
    const itemText = (item: unknown) => {
      const key =
        typeof item === 'string' && valueLabels && Object.hasOwn(valueLabels, item)
          ? valueLabels[item]
          : undefined
      return key ? t(key) : auditChangeValueText(item, empty)
    }
    return (
      <div className="flex flex-wrap gap-1.5">
        {change.added.map((item, index) => (
          <Badge key={`added-${index}`} variant="secondary">
            <span aria-label={t('auditChangeAdded')}>+</span>
            {itemText(item)}
          </Badge>
        ))}
        {change.removed.map((item, index) => (
          <Badge key={`removed-${index}`} variant="outline" className="text-muted-foreground">
            <span aria-label={t('auditChangeRemoved')}>−</span>
            <span className="line-through">{itemText(item)}</span>
          </Badge>
        ))}
      </div>
    )
  }
  return (
    <BeforeAfter
      before={auditChangeValueText(change.oldValue, empty)}
      after={auditChangeValueText(change.newValue, empty)}
      t={t}
    />
  )
}

function BeforeAfter({ before, after, t }: { before: string; after: string; t: Translate }) {
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <span className="text-muted-foreground line-through decoration-muted-foreground/60">
        <span className="sr-only">{t('auditChangeBefore')} </span>
        {before}
      </span>
      <ArrowRight className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
      <span>
        <span className="sr-only">{t('auditChangeAfter')} </span>
        {after}
      </span>
    </div>
  )
}

/** One recorded change; a group of settings lists each setting that changed. */
function ChangeFields({
  change,
  t,
}: {
  change: AuditEventDetail['changes'][number]
  t: Translate
}) {
  const settings =
    change.field === 'SETTINGS' && change.kind === 'VALUE'
      ? auditSettingChanges(change.oldValue, change.newValue, t)
      : []
  if (settings.length === 0) {
    return (
      <div className="grid grid-cols-1 items-baseline gap-x-4 gap-y-1 py-1.5 first:pt-0 last:pb-0 sm:grid-cols-[11rem_minmax(0,1fr)]">
        <dt className="text-xs font-medium text-muted-foreground">
          {t(AUDIT_FIELD_LABELS[change.field])}
        </dt>
        <dd className="min-w-0 text-sm text-foreground">
          <ChangeValue change={change} t={t} />
        </dd>
      </div>
    )
  }
  return settings.map((setting) => (
    <div
      key={setting.path}
      className="grid grid-cols-1 items-baseline gap-x-4 gap-y-1 py-1.5 first:pt-0 last:pb-0 sm:grid-cols-[11rem_minmax(0,1fr)]"
    >
      <dt className="text-xs font-medium text-muted-foreground">{setting.label}</dt>
      <dd className="min-w-0 text-sm text-foreground">
        {setting.redacted ? (
          <span className="text-muted-foreground">{t('auditChangeRedacted')}</span>
        ) : (
          <BeforeAfter before={setting.before} after={setting.after} t={t} />
        )}
      </dd>
    </div>
  ))
}

function deviceText(device: AuditEventDetail['device']): string | null {
  if (!device) return null
  const browser = [device.browser, device.browserVersion?.split('.')[0]].filter(Boolean).join(' ')
  const os = [device.os, device.osVersion].filter(Boolean).join(' ')
  return [browser, os].filter(Boolean).join(' - ') || null
}

export function AuditEventDetailContent({
  id,
  event,
  detailLoading = false,
  className,
  onAppendFilter,
}: {
  id?: string
  event: AuditEventDetail
  detailLoading?: boolean
  className?: string
  onAppendFilter: (field: string, value: string) => void
}) {
  const t = useTranslator()
  const { locale, timeZone } = useLocale()
  const [showUserAgent, setShowUserAgent] = useState(false)

  useEffect(() => {
    setShowUserAgent(false)
  }, [event.id])

  const target = event.target
  const targetName = target
    ? (target.label ?? `${t(AUDIT_TARGET_KIND_LABELS[target.kind])} ${target.oid.slice(0, 8)}`)
    : null
  const clientName = event.client
    ? (resolveLocalizedText(event.client.names, locale) ?? event.client.name)
    : null
  const device = deviceText(event.device)
  const actionValue = auditQueryValue(event.action)
  const showTarget = Boolean(target && targetName && target.oid !== event.actor.oid)
  const showClient = Boolean(
    event.clientId && event.clientId !== event.actor.id && event.clientId !== target?.id,
  )

  return (
    <div id={id} className={cn('space-y-3.5 px-4 py-3.5 sm:pr-5 sm:pl-10', className)}>
      {event.changes.length > 0 ? (
        <section className="space-y-1.5" aria-label={t('auditDetailSectionChanges')}>
          <h3 className="text-xs font-medium text-muted-foreground">
            {t('auditDetailSectionChanges')}
          </h3>
          <dl className="divide-y divide-border/50 rounded-md border border-border/70 bg-background/80 px-3.5 py-2.5">
            {event.changes.map((change) => (
              <ChangeFields key={change.field} change={change} t={t} />
            ))}
          </dl>
        </section>
      ) : null}

      <dl className="grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-3">
        <MetadataItem label={t('auditDetailAction')}>
          <span className="truncate text-muted-foreground">
            {t(AUDIT_CATEGORY_LABELS[event.category])}
          </span>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{actionValue}</code>
          <FilterFieldButton
            label={t('auditFilterByAction')}
            onClick={() => onAppendFilter('action', actionValue)}
          />
        </MetadataItem>

        <MetadataItem label={t('auditDetailSectionWho')}>
          <div className="min-w-0 flex-1">
            <ActorParty event={event} locale={locale} t={t} />
          </div>
          {event.actor.oid ? (
            <FilterFieldButton
              label={t('auditFilterByActor')}
              onClick={() => onAppendFilter('actor', event.actor.oid!)}
            />
          ) : null}
        </MetadataItem>

        {showTarget && target && targetName ? (
          <MetadataItem label={t('auditDetailSectionWhat')}>
            <div className="min-w-0 flex-1">
              <Party
                icon={
                  target.kind === 'CLIENT'
                    ? AppWindow
                    : target.kind === 'USER'
                      ? UserRound
                      : Shapes
                }
                name={targetName}
                detail={t(AUDIT_TARGET_KIND_LABELS[target.kind])}
                link={target.id ? targetLink(target.kind, target.id, targetName) : null}
              />
            </div>
            <FilterFieldButton
              label={t('auditFilterByTarget')}
              onClick={() => onAppendFilter('target', target.oid)}
            />
          </MetadataItem>
        ) : null}

        {showClient ? (
          <MetadataItem label={t('auditDetailClient')}>
            {detailLoading && event.client === undefined ? (
              <Skeleton className="h-5 w-32" />
            ) : (
              <div className="min-w-0 flex-1">
                <Party
                  icon={AppWindow}
                  name={clientName ?? t('auditDetailClientUnavailable')}
                  link={
                    clientName && event.client ? (
                      <TextLink
                        to="/clients/$clientId"
                        params={{ clientId: event.client.id }}
                      >
                        {clientName}
                      </TextLink>
                    ) : null
                  }
                />
              </div>
            )}
          </MetadataItem>
        ) : null}

        {event.authMethods.length > 0 ? (
          <MetadataItem label={t('auditDetailAuthMethods')}>
            <div className="flex flex-wrap gap-1.5">
              {event.authMethods.map((method) => (
                <Badge key={method} variant="secondary">
                  {t(AUDIT_AUTH_METHOD_LABELS[method])}
                </Badge>
              ))}
            </div>
          </MetadataItem>
        ) : null}

        {event.ipAddress ? (
          <MetadataItem label={t('auditDetailIpAddress')}>
            <CopyableValue value={event.ipAddress} label={t('auditDetailIpAddress')} />
            <FilterFieldButton
              label={t('auditFilterByIpAddress')}
              onClick={() => onAppendFilter('ipAddress', event.ipAddress as string)}
            />
          </MetadataItem>
        ) : null}

        {event.userAgent ? (
          <MetadataItem label={t('auditDetailDevice')}>
            {detailLoading && event.device === undefined ? (
              <Skeleton className="h-4 w-36" />
            ) : (
              <span className="truncate" title={event.userAgent}>
                {device ?? t('auditDetailDeviceUnknown')}
              </span>
            )}
          </MetadataItem>
        ) : null}
      </dl>

      <Collapsible
        open={showUserAgent}
        onOpenChange={setShowUserAgent}
        aria-label={t('auditDetailSectionDiagnostics')}
        className="space-y-2 border-t border-border/60 pt-2.5 text-xs text-muted-foreground"
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
          <div className="inline-flex items-center gap-1.5">
            <span>{t('auditDetailOccurredAt')}</span>
            <time dateTime={event.occurredAt} className="font-mono text-foreground">
              {formatPreciseDateTime(event.occurredAt, locale, timeZone)}
            </time>
          </div>

          <div className="inline-flex min-w-0 items-center gap-1.5">
            <span>{t('auditDetailEventId')}</span>
            <CopyableValue
              value={event.id}
              label={t('auditDetailEventId')}
              wrap="truncate"
              className="max-w-44"
            />
          </div>

          {event.requestId ? (
            <div className="inline-flex min-w-0 items-center gap-1">
              <span>{t('auditDetailRequestId')}</span>
              <CopyableValue
                value={event.requestId}
                label={t('auditDetailRequestId')}
                wrap="truncate"
                className="max-w-44"
              />
              <FilterFieldButton
                label={t('auditFilterByRequestId')}
                onClick={() => onAppendFilter('requestId', event.requestId as string)}
              />
            </div>
          ) : null}

          {event.traceId ? (
            <div className="inline-flex min-w-0 items-center gap-1.5">
              <span>{t('auditDetailTraceId')}</span>
              <CopyableValue
                value={event.traceId}
                label={t('auditDetailTraceId')}
                wrap="truncate"
                className="max-w-44"
              />
            </div>
          ) : null}

          {event.userAgent ? (
            <CollapsibleTrigger
              render={
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="h-auto px-1.5 py-0.5 text-xs text-muted-foreground hover:text-foreground"
                />
              }
            >
              <ChevronRight
                className={cn('size-3 transition-transform', showUserAgent && 'rotate-90')}
                aria-hidden="true"
              />
              {t('auditDetailShowUserAgent')}
            </CollapsibleTrigger>
          ) : null}
        </div>

        {event.userAgent ? (
          <CollapsibleContent>
            <CopyableValue
              layout="block"
              value={event.userAgent}
              label={t('auditDetailUserAgent')}
            />
          </CollapsibleContent>
        ) : null}
      </Collapsible>
    </div>
  )
}

export interface AuditEventStandaloneCardProps {
  event: AuditEventDetail | null | undefined
  loading?: boolean
  error?: {
    kind: 'error' | 'forbidden'
    title: string
    description: string
    issues?: ReadonlyArray<GraphQLIssue>
    requestId?: string
    traceId?: string
  } | null
  onRetry?: () => void
  onClose: () => void
  onAppendFilter: (field: string, value: string) => void
}

export function AuditEventStandaloneCard({
  event,
  loading = false,
  error = null,
  onRetry,
  onClose,
  onAppendFilter,
}: AuditEventStandaloneCardProps) {
  const t = useTranslator()
  const { locale } = useLocale()

  return (
    <section
      role="region"
      aria-label={t('auditDetailTitle')}
      className="overflow-hidden rounded-lg border border-border bg-card"
    >
      <div className="flex items-start justify-between gap-3 border-b border-border bg-muted/30 px-4 py-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2.5">
          {event ? (
            <>
              <span className="text-sm text-muted-foreground">
                <AuditEventSentence event={event} locale={locale} />
              </span>
              <AuditOutcomeBadge event={event} />
            </>
          ) : (
            <h2 className="text-sm font-medium text-foreground">{t('auditDetailTitle')}</h2>
          )}
        </div>
        <Button
          type="button"
          size="icon-xs"
          variant="ghost"
          aria-label={t('auditDetailClose')}
          onClick={onClose}
        >
          <X className="size-4" aria-hidden="true" />
        </Button>
      </div>

      {loading ? (
        <div className="space-y-3 px-4 py-4" aria-busy="true">
          <Skeleton className="h-4 w-1/3" />
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        </div>
      ) : error ? (
        <div className="px-4 py-4">
          <AsyncState
            kind={error.kind}
            title={error.title}
            description={error.description}
            issues={error.issues}
            requestId={error.requestId}
            traceId={error.traceId}
            onRetry={onRetry}
          />
        </div>
      ) : !event ? (
        <div className="px-4 py-4">
          <AsyncState
            kind="empty"
            compact
            title={t('auditDetailUnavailable')}
            description={t('auditDetailUnavailableDescription')}
          />
        </div>
      ) : (
        <AuditEventDetailContent
          event={event}
          detailLoading={false}
          className="px-4 py-3.5 sm:px-4"
          onAppendFilter={onAppendFilter}
        />
      )}
    </section>
  )
}
