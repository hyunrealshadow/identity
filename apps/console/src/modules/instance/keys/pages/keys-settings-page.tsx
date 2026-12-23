import { OperationDialogButton } from '#/components/operation-dialog-button'
import { ConsoleCreateRequestEncryptionKeyDocument, ConsoleCreateSigningKeyDocument, ConsoleRevokeKeyDocument, ConsoleRotateAndRevokeKeyDocument, ConsoleRotateKeyDocument, ConsoleSetDefaultSigningAlgorithmDocument } from '#/generated/graphql'
import { Button } from '@unrealshadow/ui-kit/components/button'
import { Checkbox } from '@unrealshadow/ui-kit/components/checkbox'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@unrealshadow/ui-kit/components/dialog'
import { Field, FieldLabel } from '@unrealshadow/ui-kit/components/field'
import { Skeleton } from '@unrealshadow/ui-kit/components/skeleton'
import { useOverlayState } from '@unrealshadow/ui-kit/hooks/use-overlay-state'
import { useNavigate } from '@tanstack/react-router'
import { Plus } from 'lucide-react'
import { useMemo, useState } from 'react'

import { AsyncState } from '#/components/async-state'
import { ConfirmationDialog } from '#/components/confirmation-dialog'
import { CopyableValue } from '#/components/copy-button'
import { CursorPagination } from '#/components/cursor-pagination'
import { ResourceTable, type ResourceColumn } from '#/components/resource-table'
import { TableRowActions, type TableRowAction } from '#/components/table-row-actions'
import {
  ConsoleJwksUriDocument,
  ConsoleKeysDocument,
  ConsoleSigningKeyAlgorithmsDocument,
  ConsoleSigningKeyDefaultsDocument,
  type ConsoleJwksUriQuery,
  type ConsoleJwksUriQueryVariables,
  type ConsoleKeysQuery,
  type ConsoleKeysQueryVariables,
  type ConsoleSigningKeyAlgorithmsQuery,
  type ConsoleSigningKeyAlgorithmsQueryVariables,
  type ConsoleSigningKeyDefaultsQuery,
  type ConsoleSigningKeyDefaultsQueryVariables,
  type KeyUse,
  type SigningAlgorithm,
} from '#/generated/graphql'
import { useAuth } from '#/lib/auth/context'
import { jwtKeyId } from '#/lib/auth/oidc'
import { formatDateTime } from '#/lib/format'
import { failureDescriptionKey, failureTitleKey } from '#/lib/graphql/presentation'
import { useConsoleQuery } from '#/lib/graphql/use-console-query'
import { useLocale, useTranslator, type MessageKey } from '#/lib/i18n'
import { flash } from '#/lib/flash'
import { useCursorPagination } from '#/lib/use-cursor-pagination'
import { RbacMutationFeedback } from '#/components/rbac-feedback'
import type { RbacFeedbackState } from '#/lib/rbac-errors'
import { RbacAccessRestricted } from '#/components/role-access'
import { UserSelectField } from '#/components/form-fields'
import { useInstanceSettings } from '../../settings/components/instance-settings-context'
import { mutationFeedback, networkFeedback } from '../../settings/lib/feedback'
import { AddRequestEncryptionKeyDialog } from '../components/add-request-encryption-key-dialog'
import { KeyStatusChip } from '../components/key-status'
import { useKeyMutations } from '../hooks/key-mutations'
import {
  AlgorithmSelect,
  formatSigningAlgorithm,
  optionId,
} from '../components/algorithm-select'
import { KEYS_PAGE_SIZE, keysQueryVariables, type KeysSearch } from '../lib/keys-search'

const noVariables = {}

type ManagedKey = NonNullable<ConsoleKeysQuery['keys']>['edges'][number]['node']
const keyOperations = {
  setDefault: ConsoleSetDefaultSigningAlgorithmDocument,
  rotate: ConsoleRotateKeyDocument,
  rotateAndRevoke: ConsoleRotateAndRevokeKeyDocument,
  revoke: ConsoleRevokeKeyDocument,
}

type Action = keyof typeof keyOperations

/** Copy that differs between the uses of a key. */
const COPY: Record<
  KeyUse,
  {
    path:
      | '/settings/signing-keys'
      | '/settings/request-encryption-keys'
      | '/settings/data-protection-keys'
      | '/settings/pseudonymization-keys'
    title: MessageKey
    description: MessageKey
    listHint: MessageKey
    rotateDescription: MessageKey
    rotateAndRevokeDescription: MessageKey
    revokeDescription: MessageKey
  }
> = {
  SIGNING: {
    path: '/settings/signing-keys',
    title: 'keysSigningTitle',
    description: 'keysSigningDescription',
    listHint: 'keysSigningListHint',
    rotateDescription: 'keysRotateSigningHint',
    rotateAndRevokeDescription: 'keysRotateAndRevokeSigningHint',
    revokeDescription: 'keysRevokeSigningDescription',
  },
  REQUEST_ENCRYPTION: {
    path: '/settings/request-encryption-keys',
    title: 'keysRequestEncryptionTitle',
    description: 'keysRequestEncryptionDescription',
    listHint: 'keysRequestEncryptionListHint',
    rotateDescription: 'keysRotateRequestEncryptionHint',
    rotateAndRevokeDescription: 'keysRotateAndRevokeRequestEncryptionHint',
    revokeDescription: 'keysRevokeRequestEncryptionDescription',
  },
  DATA_PROTECTION: {
    path: '/settings/data-protection-keys',
    title: 'keysDataProtectionTitle',
    description: 'keysDataProtectionDescription',
    listHint: 'keysDataProtectionListHint',
    rotateDescription: 'keysRotateDataProtectionHint',
    rotateAndRevokeDescription: 'keysRotateAndRevokeDataProtectionHint',
    revokeDescription: 'keysRevokeDataProtectionDescription',
  },
  PSEUDONYMIZATION: {
    path: '/settings/pseudonymization-keys',
    title: 'keysPseudonymizationTitle',
    description: 'keysPseudonymizationDescription',
    listHint: 'keysPseudonymizationListHint',
    rotateDescription: 'keysRotatePseudonymizationHint',
    rotateAndRevokeDescription: 'keysRotateAndRevokePseudonymizationHint',
    revokeDescription: 'keysRevokePseudonymizationDescription',
  },
}

export function KeysSettingsPage({ use, search }: { use: KeyUse; search: KeysSearch }) {
  const navigate = useNavigate()
  const { keys: scope, permissionsPending } = useInstanceSettings()
  if (!scope.read && !permissionsPending) {
    return (
      <RbacAccessRestricted
        title="keysNoReadTitle"
        description="keysNoReadDescription"
        onBack={() => void navigate({ to: '/' })}
        backLabel="goHome"
      />
    )
  }
  // Keyed by use so switching tabs never carries a dialog or feedback over.
  return <KeysSection key={use} use={use} search={search} />
}

function KeysSection({ use, search }: { use: KeyUse; search: KeysSearch }) {
  const t = useTranslator()
  const { locale, timeZone } = useLocale()
  const navigate = useNavigate()
  const { keys: scope } = useInstanceSettings()
  const { signIn, accessToken } = useAuth()

  // Console holds a JWT access token, so only revoking the key that signed it
  // ends this session. Other keys leave it untouched.
  function signsSession(key: ManagedKey): boolean {
    if (!signing) return false
    const token = accessToken()
    const kid = token ? jwtKeyId(token) : null
    return kid !== null && key.keyIds.includes(kid)
  }
  const copy = COPY[use]
  const mutations = useKeyMutations()
  const confirmDialog = useOverlayState()
  const createDialog = useOverlayState()
  const [target, setTarget] = useState<{ action: Action; key: ManagedKey } | null>(null)
  const [pending, setPending] = useState(false)
  const [feedback, setFeedback] = useState<RbacFeedbackState | null>(null)
  const [confirmFeedback, setConfirmFeedback] = useState<RbacFeedbackState | null>(null)

  const listVariables = useMemo(
    () => (scope.read ? keysQueryVariables(use, search) : null),
    [scope.read, use, search.show, search.size, search.after, search.before],
  )
  const list = useConsoleQuery<ConsoleKeysQuery, ConsoleKeysQueryVariables>(
    ConsoleKeysDocument,
    listVariables,
    Boolean(listVariables),
    'missing_key_connection',
    { keepPreviousData: true },
  )
  const signing = use === 'SIGNING'
  const requestEncryption = use === 'REQUEST_ENCRYPTION'
  // The public part of both is in the JWKS, and both are added by hand.
  const published = signing || requestEncryption
  const canAdd = signing ? scope.create : requestEncryption && scope.createRequestEncryption
  const jwks = useConsoleQuery<ConsoleJwksUriQuery, ConsoleJwksUriQueryVariables>(
    ConsoleJwksUriDocument,
    published ? {} : null,
    published,
    'missing_instance_metadata',
  )
  const defaults = useConsoleQuery<
    ConsoleSigningKeyDefaultsQuery,
    ConsoleSigningKeyDefaultsQueryVariables
  >(
    ConsoleSigningKeyDefaultsDocument,
    signing ? {} : null,
    signing,
    'missing_signing_key_defaults',
  )
  const jwksUri = jwks.data?.instanceMetadata.jwksUri
  const defaultAlgorithm = defaults.data?.defaultSigningAlgorithm ?? null
  const activeAlgorithms = defaults.data?.activeSigningAlgorithms ?? []
  const connection = list.data?.keys
  const pager = useCursorPagination({
    search,
    variables: listVariables,
    onNavigate: (cursor) =>
      void navigate({
        to: copy.path,
        search: { ...search, after: undefined, before: undefined, ...cursor },
      }),
  })

  function refresh() {
    void list.refresh()
    if (signing) {
      void defaults.refresh()
    }
  }

  /** The algorithm `key` would become the default for; null when it already is. */
  function defaultCandidate(key: ManagedKey): SigningAlgorithm | null {
    const algorithm = activeAlgorithms.find(
      (candidate) => formatSigningAlgorithm(candidate) === key.algorithms[0],
    )
    return algorithm && algorithm !== defaultAlgorithm ? algorithm : null
  }

  function ask(action: Action, key: ManagedKey) {
    setFeedback(null)
    setConfirmFeedback(null)
    setTarget({ action, key })
    confirmDialog.open()
  }

  async function confirm() {
    if (!target || pending) return
    const { action, key } = target
    const algorithm = action === 'setDefault' ? defaultCandidate(key) : null
    if (action === 'setDefault' && !algorithm) return
    setPending(true)
    setConfirmFeedback(null)
    try {
      if (algorithm) {
        const response = await mutations.setDefaultSigningAlgorithm(algorithm)
        if (!response.data?.setDefaultSigningAlgorithm) {
          setConfirmFeedback(
            mutationFeedback(response, 'missing_set_default_signing_algorithm_payload'),
          )
          return
        }
        confirmDialog.close()
        refresh()
        flash.success(t('keysDefaultSigningAlgorithmUpdatedToast'))
        return
      }
      let result: Parameters<typeof mutationFeedback>[0]
      let done: boolean
      if (action === 'rotate') {
        const response = await mutations.rotate(key.id)
        result = response
        done = Boolean(response.data?.rotateKey)
      } else if (action === 'rotateAndRevoke') {
        const response = await mutations.rotateAndRevoke(key.id)
        result = response
        done = Boolean(response.data?.rotateAndRevokeKey)
      } else {
        const response = await mutations.revoke(key.id)
        result = response
        done = Boolean(response.data?.revokeKey)
      }
      if (!done) {
        setConfirmFeedback(mutationFeedback(result, `missing_${action}_key_payload`))
        return
      }
      confirmDialog.close()
      flash.success(
        t(
          action === 'rotate'
            ? 'keysRotatedToast'
            : action === 'rotateAndRevoke'
              ? 'keysRotatedAndRevokedToast'
              : 'keysRevokedToast',
        ),
      )
      if (action !== 'rotate' && signsSession(key)) {
        // The token this page uses stopped validating. Sign in again right
        // away instead of failing on the next request; an SSO session that
        // survived returns here without a prompt.
        void signIn()
        return
      }
      refresh()
    } catch {
      setConfirmFeedback(networkFeedback(`${action}_key_request_failed`))
    } finally {
      setPending(false)
    }
  }

  const items = (connection?.edges ?? []).map(({ node }) => node)
  // Revoking a key in use needs another active key of its use, except for
  // request encryption. The server enforces this; the listed keys only decide whether
  // to offer it.
  const activeCount = items.filter((key) => key.status === 'ACTIVE').length

  function rowActions(key: ManagedKey): TableRowAction[] {
    const actions: TableRowAction[] = []
    if (key.status === 'ACTIVE') {
      if (signing && scope.create && defaultCandidate(key)) {
        actions.push({
          id: 'setDefault',
          operation: keyOperations.setDefault,
          label: t('keysSetDefault'),
          section: 'state',
          onAction: () => ask('setDefault', key),
        })
      }
      if (scope.rotate) {
        actions.push({
          id: 'rotate',
          operation: keyOperations.rotate,
          label: t('keysRotate'),
          section: 'state',
          onAction: () => ask('rotate', key),
        })
      }
      if (scope.rotateAndRevoke) {
        actions.push({
          id: 'rotateAndRevoke',
          operation: keyOperations.rotateAndRevoke,
          label: t('keysRotateAndRevoke'),
          section: 'danger',
          onAction: () => ask('rotateAndRevoke', key),
        })
      }
      if (scope.revoke && (requestEncryption || activeCount > 1)) {
        actions.push({
          id: 'revoke',
          operation: keyOperations.revoke,
          label: t('tableActionRevoke'),
          section: 'danger',
          onAction: () => ask('revoke', key),
        })
      }
    } else if (scope.revoke && (key.status === 'RETIRED' || key.status === 'EXPIRED')) {
      actions.push({
        id: 'revoke',
        operation: keyOperations.revoke,
        label: t('tableActionRevoke'),
        section: 'danger',
        onAction: () => ask('revoke', key),
      })
    }
    return actions
  }

  const columns: ResourceColumn<ManagedKey>[] = [
    {
      id: 'status',
      label: t('keysColumnStatus'),
      render: (key) => <KeyStatusChip use={use} status={key.status} inUse={key.inUse} />,
    },
    {
      id: 'keyId',
      label: t('keysColumnKeyId'),
      primary: true,
      render: (key) => (
        <CopyableValue value={key.keyId} label={t('keysColumnKeyId')} />
      ),
    },
    {
      id: 'algorithm',
      label: t('keysColumnAlgorithm'),
      // A key that serves several algorithms leads with one and counts the rest.
      render: (key) => (
        <span className="whitespace-nowrap text-sm" title={key.algorithms.join(', ')}>
          {key.algorithms[0]}
          {key.algorithms.length > 1 ? (
            <span className="ml-1.5 text-xs text-muted-foreground">
              {t('keysMoreAlgorithms', { count: key.algorithms.length - 1 })}
            </span>
          ) : null}
        </span>
      ),
    },
    {
      id: 'created',
      label: t('tableColumnCreated'),
      render: (key) => (
        <span className="whitespace-nowrap text-sm">
          {formatDateTime(key.createdAt, locale, timeZone)}
        </span>
      ),
    },
    {
      id: 'expires',
      label: t('keysColumnExpires'),
      render: (key) => (
        <span className="whitespace-nowrap text-sm">
          {formatDateTime(key.expiresAt, locale, timeZone)}
        </span>
      ),
    },
  ]
  // The column only appears when some row can be acted on. While rows load,
  // the permissions decide, so the header does not change when they arrive.
  const canAct = scope.rotate || scope.rotateAndRevoke || scope.revoke
  const hasActions = connection
    ? items.some((key) => rowActions(key).length > 0)
    : canAct
  if (hasActions) {
    columns.push({
      id: 'actions',
      label: t('keysColumnActions'),
      render: (key) => <TableRowActions subject={key.keyId} actions={rowActions(key)} />,
    })
  }

  const dialogText: Record<Action, { title: MessageKey; description: MessageKey; confirm: MessageKey }> = {
    setDefault: {
      title: 'keysSetDefaultTitle',
      description: 'keysSetDefaultDescription',
      confirm: 'keysSetDefault',
    },
    rotate: { title: 'keysRotateTitle', description: copy.rotateDescription, confirm: 'keysRotate' },
    rotateAndRevoke: {
      title: 'keysRotateAndRevokeTitle',
      description: copy.rotateAndRevokeDescription,
      confirm: 'keysRotateAndRevoke',
    },
    revoke: { title: 'keysRevokeTitle', description: copy.revokeDescription, confirm: 'keysRevoke' },
  }
  const text = dialogText[target?.action ?? 'rotate']

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold tracking-tight">{t(copy.title)}</h2>
          <p className="mt-1 max-w-3xl text-sm leading-6 text-muted-foreground">
            {t(copy.description)}
          </p>
        </div>
        {canAdd ? (
          <OperationDialogButton
            operation={signing ? ConsoleCreateSigningKeyDocument : ConsoleCreateRequestEncryptionKeyDocument}
            className="shrink-0"
            onOpen={() => {
              setFeedback(null)
              createDialog.open()
            }}
          >
            <Plus className="size-4" aria-hidden="true" />
            {t(signing ? 'keysAddSigning' : 'keysAddRequestEncryption')}
          </OperationDialogButton>
        ) : null}
      </div>

      {feedback ? (
        <RbacMutationFeedback feedback={feedback} onReload={refresh} reloadPending={list.refreshing} />
      ) : null}

      <section className="space-y-3">
        <div>
          <p className="text-xs leading-5 text-muted-foreground">{t(copy.listHint)}</p>
          {published ? (
            // Fixed height, so the table does not move when the address arrives.
            <div className="mt-1.5 flex h-7 min-w-0 items-center gap-1">
              <span className="text-xs text-muted-foreground">{t('keysJwksUri')}</span>
              {jwksUri ? (
                <CopyableValue value={jwksUri} label={t('keysJwksUri')} wrap="truncate" />
              ) : (
                <Skeleton className="h-5 w-72 rounded-md" />
              )}
            </div>
          ) : null}
        </div>
        <ResourceTable
          id={`keys-${use.toLowerCase()}`}
          label={t(copy.title)}
          filters={
            <div className="w-44">
              <UserSelectField
                name="key-visibility"
                label={t('keysShow')}
                hideLabel
                value={search.show ?? 'valid'}
                onChange={(value) =>
                  void navigate({
                    to: copy.path,
                    search: { show: value === 'all' ? 'all' : undefined, size: search.size },
                  })
                }
                options={[
                  { id: 'valid', label: t('keysShowValid') },
                  { id: 'all', label: t('keysShowAll') },
                ]}
              />
            </div>
          }
          items={items}
          onOrderChange={() => undefined}
          onRefresh={refresh}
          refreshing={list.refreshing || list.status === 'loading'}
          emptyState={
            list.status === 'error' ? (
              <AsyncState
                kind={list.forbidden ? 'forbidden' : 'error'}
                title={t(failureTitleKey(list.failure, list.forbidden))}
                description={t(failureDescriptionKey(list.failure, list.forbidden))}
                requestId={list.requestId}
                traceId={list.traceId}
                issues={list.errors}
                onRetry={() => void list.refresh()}
              />
            ) : (
              <AsyncState kind="empty" compact title={t('keysEmpty')} />
            )
          }
          pagination={
            connection ? (
              <CursorPagination
                label={t(copy.title)}
                pageCount={connection.edges.length}
                totalCount={connection.totalCount}
                pageInfo={connection.pageInfo}
                controller={pager}
                isDisabled={list.refreshing}
                pageSize={search.size ?? KEYS_PAGE_SIZE}
                onPageSizeChange={(size) =>
                  void navigate({
                    to: copy.path,
                    search: { ...search, size, after: undefined, before: undefined },
                  })
                }
              />
            ) : null
          }
          columns={columns}
        />
      </section>

      {/* Dialogs stay mounted outside the row menu so closing it keeps them. */}
      <ConfirmationDialog
        state={{
          ...confirmDialog,
          close() {
            setConfirmFeedback(null)
            confirmDialog.close()
          },
          setOpen(open) {
            if (!open) setConfirmFeedback(null)
            confirmDialog.setOpen(open)
          },
        }}
        title={t(text.title)}
        description={t(text.description, { algorithm: target?.key.algorithms[0] ?? '' })}
        confirmLabel={t(text.confirm)}
        destructive={target?.action === 'rotateAndRevoke' || target?.action === 'revoke'}
        pending={pending}
        onConfirm={() => void confirm()}
      >
        <div className="space-y-3">
          {confirmFeedback ? (
            <RbacMutationFeedback
              feedback={confirmFeedback}
              onReload={refresh}
              reloadPending={list.refreshing}
            />
          ) : null}
          {target ? (
            <div className="space-y-3">
              <dl className="grid gap-3">
                <div className="min-w-0">
                  <dt className="text-xs text-muted-foreground">{t('keysColumnKeyId')}</dt>
                  <dd className="break-all font-mono text-sm">{target.key.keyId}</dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-xs text-muted-foreground">{t('keysColumnAlgorithm')}</dt>
                  <dd className="text-sm">{target.key.algorithms.join(', ')}</dd>
                </div>
              </dl>
              {(target.action === 'revoke' || target.action === 'rotateAndRevoke') &&
              signsSession(target.key) ? (
                <p className="text-muted-foreground">{t('keysSignInAgainNotice')}</p>
              ) : null}
            </div>
          ) : null}
        </div>
      </ConfirmationDialog>
      {signing && scope.create ? (
        <AddSigningKeyDialog
          state={createDialog}
          onCreated={() => {
            refresh()
            flash.success(t('keysAddedToast'))
          }}
        />
      ) : null}
      {requestEncryption && canAdd ? (
        <AddRequestEncryptionKeyDialog
          state={createDialog}
          onCreated={() => {
            refresh()
            flash.success(t('keysRequestEncryptionAddedToast'))
          }}
        />
      ) : null}
    </div>
  )
}

function AddSigningKeyDialog({
  state,
  onCreated,
}: {
  state: ReturnType<typeof useOverlayState>
  onCreated: () => void
}) {
  const t = useTranslator()
  const mutations = useKeyMutations()
  // Loaded with the page, so the dialog opens with its options ready.
  const algorithms = useConsoleQuery<
    ConsoleSigningKeyAlgorithmsQuery,
    ConsoleSigningKeyAlgorithmsQueryVariables
  >(ConsoleSigningKeyAlgorithmsDocument, noVariables, true, 'missing_signing_key_algorithms')
  const options = algorithms.data?.signingKeyAlgorithms ?? []
  // A new key is a deliberate choice: nothing is preselected.
  const [choice, setChoice] = useState<string | null>(null)
  const [setAsDefault, setSetAsDefault] = useState(false)
  const [pending, setPending] = useState(false)
  const [feedback, setFeedback] = useState<RbacFeedbackState | null>(null)
  const selected = options.find((option) => optionId(option) === choice) ?? null

  async function submit() {
    if (pending || !selected) return
    setPending(true)
    setFeedback(null)
    try {
      const result = await mutations.createSigning(
        selected.algorithm,
        selected.keyAlgorithm,
        setAsDefault,
      )
      if (!result.data?.createSigningKey) {
        setFeedback(mutationFeedback(result, 'missing_create_signing_key_payload'))
        return
      }
      state.close()
      onCreated()
    } catch {
      setFeedback(networkFeedback('create_signing_key_request_failed'))
    } finally {
      setPending(false)
    }
  }

  return (
    <Dialog
      open={state.isOpen}
      onOpenChange={(open) => {
        if (!open && pending) return
        state.setOpen(open)
        if (!open) {
          setFeedback(null)
          setChoice(null)
          setSetAsDefault(false)
        }
      }}
    >
      <DialogContent showCloseButton={!pending} closeLabel={t('close')}>
        <form
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault()
            void submit()
          }}
        >
          <DialogHeader>
            <DialogTitle>{t('keysAddSigningTitle')}</DialogTitle>
            <DialogDescription>{t('keysAddSigningDescription')}</DialogDescription>
          </DialogHeader>
          {feedback ? <RbacMutationFeedback feedback={feedback} /> : null}
          <AlgorithmSelect
            label={t('keysSigningAlgorithm')}
            placeholder={t('keysChooseSigningAlgorithm')}
            value={selected ? optionId(selected) : null}
            onChange={setChoice}
            isDisabled={pending || options.length === 0}
            options={options.map((option) => ({
              id: optionId(option),
              name: formatSigningAlgorithm(option.algorithm),
              detail: option.keyName,
            }))}
          />
          <Field orientation="horizontal">
            <Checkbox
              id="set-as-default-signing-algorithm"
              checked={setAsDefault}
              disabled={pending}
              onCheckedChange={(checked) => setSetAsDefault(Boolean(checked))}
            />
            <FieldLabel htmlFor="set-as-default-signing-algorithm">
              {t('keysAddSigningSetAsDefault')}
            </FieldLabel>
          </Field>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={pending} onClick={() => state.close()}>
              {t('tableCancel')}
            </Button>
            <Button type="submit" disabled={!selected} loading={pending}>
              {pending ? null : <Plus className="size-4" aria-hidden="true" />}
              {t('keysAdd')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
