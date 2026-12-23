import { Button } from '@unrealshadow/ui-kit/components/button'
import { useDeferredValue, useState } from 'react'

import {
  UserSelectField,
  UserTextField,
  type SelectOption,
} from '#/components/form-fields'
import {
  ConsolePseudonymUsersDocument,
  ConsolePseudonymUserSessionsDocument,
} from '#/generated/graphql'
import { cursorPage } from '#/lib/cursor-page'
import { formatDateTime } from '#/lib/format'
import { sameVariable, useConsoleQuery } from '#/lib/graphql/use-console-query'
import { useLocale, useTranslator } from '#/lib/i18n'
import type { PageCursor } from '#/lib/use-cursor-pagination'

const PAGE_SIZE = 20

export function PseudonymSubjectPicker({
  canBrowseSessions,
  disabled,
  onSelect,
}: {
  canBrowseSessions: boolean
  disabled: boolean
  onSelect: (id: string) => void
}) {
  const t = useTranslator()
  const { locale, timeZone } = useLocale()
  const [kind, setKind] = useState('USER')
  const [search, setSearch] = useState('')
  const [user, setUser] = useState<SelectOption>()
  const [session, setSession] = useState<SelectOption>()
  const [userCursor, setUserCursor] = useState<PageCursor>({})
  const [sessionCursor, setSessionCursor] = useState<PageCursor>({})
  const searchTerm = useDeferredValue(search.trim())
  const browsingSessions = canBrowseSessions && kind === 'SESSION'

  const users = useConsoleQuery(
    ConsolePseudonymUsersDocument,
    {
      filter: searchTerm ? { query: searchTerm } : undefined,
      ...cursorPage(PAGE_SIZE, userCursor.after, userCursor.before),
    },
    true,
    'missing_pseudonym_users',
    { keepPreviousData: true },
  )
  const userPage = users.data?.users
  const userOptions = userPage?.edges.map(({ node }) => ({
    id: node.id,
    label: node.username,
  })) ?? []

  const sessions = useConsoleQuery(
    ConsolePseudonymUserSessionsDocument,
    browsingSessions && user
      ? {
          userId: user.id,
          ...cursorPage(PAGE_SIZE, sessionCursor.after, sessionCursor.before),
        }
      : null,
    browsingSessions && Boolean(user),
    'missing_pseudonym_sessions',
    { keepPreviousData: sameVariable('userId') },
  )
  const sessionPage = sessions.data?.user?.sessions
  const sessionOptions = sessionPage?.edges.map(({ node }) => ({
    id: node.id,
    label: t('pseudonymsSessionOption', {
      device: node.deviceName || node.browserName || t('pseudonymsUnknownDevice'),
      time: formatDateTime(node.createdAt, locale, timeZone),
      id: node.id.slice(-8),
    }),
  })) ?? []

  return (
    <div className="space-y-3">
      {canBrowseSessions ? (
        <UserSelectField
          name="kind"
          label={t('pseudonymsKind')}
          value={kind}
          options={[
            { id: 'USER', label: t('pseudonymsKindUser') },
            { id: 'SESSION', label: t('pseudonymsKindSession') },
          ]}
          isDisabled={disabled}
          onChange={(next) => {
            setKind(next)
            setSession(undefined)
            setSessionCursor({})
            onSelect(next === 'USER' ? user?.id ?? '' : '')
          }}
        />
      ) : null}
      <div
        onKeyDown={(event) => {
          if (event.key === 'Enter' && !event.nativeEvent.isComposing) event.preventDefault()
        }}
      >
        <UserTextField
          name="userSearch"
          label={t('pseudonymsSearchUsers')}
          value={search}
          onChange={(next) => {
            setSearch(next)
            setUserCursor({})
          }}
          isDisabled={disabled}
          autoComplete="off"
        />
      </div>
      <SubjectOptions
        name="user"
        label={t('pseudonymsKindUser')}
        placeholder={t('pseudonymsChooseUser')}
        options={userOptions}
        selected={user}
        pageInfo={userPage?.pageInfo}
        loading={users.status === 'loading' || users.refreshing || searchTerm !== search.trim()}
        failed={users.status === 'error'}
        disabled={disabled}
        onRetry={() => void users.refresh()}
        onPage={setUserCursor}
        onSelect={(option) => {
          setUser(option)
          setSession(undefined)
          setSessionCursor({})
          onSelect(browsingSessions ? '' : option?.id ?? '')
        }}
      />
      {browsingSessions && user ? (
        <SubjectOptions
          name="session"
          label={t('pseudonymsKindSession')}
          placeholder={t('pseudonymsChooseSession')}
          options={sessionOptions}
          selected={session}
          pageInfo={sessionPage?.pageInfo}
          loading={sessions.status === 'loading' || sessions.refreshing}
          failed={
            sessions.status === 'error' ||
            sessions.partial ||
            (sessions.status === 'ready' && !sessionPage)
          }
          disabled={disabled}
          onRetry={() => void sessions.refresh()}
          onPage={setSessionCursor}
          onSelect={(option) => {
            setSession(option)
            onSelect(option?.id ?? '')
          }}
        />
      ) : null}
    </div>
  )
}

function SubjectOptions({
  name,
  label,
  placeholder,
  options,
  selected,
  pageInfo,
  loading,
  failed,
  disabled,
  onRetry,
  onPage,
  onSelect,
}: {
  name: string
  label: string
  placeholder: string
  options: SelectOption[]
  selected?: SelectOption
  pageInfo?: {
    startCursor?: string | null
    endCursor?: string | null
    hasPreviousPage: boolean
    hasNextPage: boolean
  }
  loading: boolean
  failed: boolean
  disabled: boolean
  onRetry: () => void
  onPage: (cursor: PageCursor) => void
  onSelect: (option?: SelectOption) => void
}) {
  const t = useTranslator()
  const start = pageInfo?.hasPreviousPage ? pageInfo.startCursor : null
  const end = pageInfo?.hasNextPage ? pageInfo.endCursor : null
  const items = [
    { id: '', label: placeholder },
    ...options,
    ...(selected && !options.some(({ id }) => id === selected.id) ? [selected] : []),
  ]

  return (
    <div className="space-y-2" aria-busy={loading}>
      <UserSelectField
        name={name}
        label={label}
        value={selected?.id ?? ''}
        options={items}
        isDisabled={disabled || loading || failed || items.length === 1}
        description={loading ? t('loading') : undefined}
        error={failed ? t('pseudonymsOptionsFailed') : undefined}
        onChange={(id) => onSelect(id ? items.find((item) => item.id === id) : undefined)}
      />
      {failed ? (
        <Button type="button" size="sm" variant="outline" disabled={disabled} onClick={onRetry}>
          {t('retry')}
        </Button>
      ) : !loading && options.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t('pseudonymsNoOptions')}</p>
      ) : null}
      {start || end ? (
        <div className="flex gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={disabled || loading || !start}
            onClick={() => start && onPage({ before: start })}
          >
            {t('previousPage')}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={disabled || loading || !end}
            onClick={() => end && onPage({ after: end })}
          >
            {t('nextPage')}
          </Button>
        </div>
      ) : null}
    </div>
  )
}
