import {
  ConsoleDeleteClientDocument,
  ConsoleDisableClientDocument,
  ConsoleEnableClientDocument,
  ConsoleUpdateClientDocument,
} from '#/generated/graphql'
import { OperationDialogButton } from '#/components/operation-dialog-button'
import {
  Alert,
  AlertDescription,
  AlertTitle,
} from '@unrealshadow/ui-kit/components/alert'
import { Button } from '@unrealshadow/ui-kit/components/button'
import { useOverlayState } from '@unrealshadow/ui-kit/hooks/use-overlay-state'
import { useNavigate } from '@tanstack/react-router'
import { Power, ShieldCheck, ShieldOff, Trash2, TriangleAlert } from 'lucide-react'
import { useEffect, useState } from 'react'

import { ConfirmationDialog } from '#/components/confirmation-dialog'
import { LocalizedTextField } from '#/components/localized-text-field'
import {
  SettingsGroup,
  SettingsGroupSkeleton,
  SettingsRow,
} from '#/components/settings-section'
import { formatDateTime } from '#/lib/format'
import { useLocale, useTranslator } from '#/lib/i18n'
import { toast } from '#/lib/toast'
import { RbacMutationFeedback } from '#/components/rbac-feedback'
import type { RbacFeedbackState } from '#/lib/rbac-errors'
import { ApplicationLinkRows } from '../components/advanced-fields'
import { useClientDetail, type ConsoleClient } from '../components/client-detail-shell'
import { ClientEditForm, useClientEditable } from '../components/client-edit-form'
import {
  ClientDeleteDialog,
  ClientStateDialog,
} from '../components/client-lifecycle-dialogs'
import { useClientMutations } from '../hooks/client-mutations'
import { mutationFeedback, useClientEditor } from '../hooks/use-client-editor'
import { formSeed, settingsDraftFromClient, settingsInput } from '../lib/client-form'

export function ClientGeneralPage() {
  const { client } = useClientDetail()
  if (!client) return <ClientGeneralSkeleton />
  return <ClientGeneral key={formSeed(client)} client={client} />
}

/** Matches the groups below, in order, so loading keeps the layout. */
function ClientGeneralSkeleton() {
  return (
    <div className="space-y-6" aria-busy="true">
      <SettingsGroupSkeleton rows={['localized', 'localizedTextarea', 'value', 'value']} />
      <SettingsGroupSkeleton rows={['textarea', 'textarea', 'textarea', 'textarea', 'textarea']} />
    </div>
  )
}

function ClientGeneral({ client }: { client: ConsoleClient }) {
  const t = useTranslator()
  const { locale, timeZone } = useLocale()
  const { scope } = useClientDetail()
  const editor = useClientEditor(client)
  const disabled = editor.pending || !useClientEditable(client)
  const { text } = editor

  return (
    <ClientEditForm
      client={client}
      editor={editor}
      after={
        <>
          {!client.enabled ? (
            <Alert className="console-card border border-border text-warning">
              <TriangleAlert aria-hidden="true" />
              <AlertTitle>{t('clientsDisabledTitle')}</AlertTitle>
              <AlertDescription>{t('clientsDisabledDescription')}</AlertDescription>
            </Alert>
          ) : null}
          {!client.builtIn && (scope.state || scope.delete || scope.update) ? (
            <ClientLifecycle client={client} />
          ) : null}
        </>
      }
    >
      <SettingsGroup title={t('clientsBasicSection')}>
        <SettingsRow>
          <LocalizedTextField
            name="names"
            label={t('localizedName')}
            defaultValue={text.name}
            onDefaultValueChange={(name) => editor.setText({ ...text, name })}
            value={text.names}
            onChange={(names) => editor.setText({ ...text, names })}
            isDisabled={disabled}
            isRequired
            maxLength={256}
            error={
              editor.nameError
                ? t(editor.nameError)
                : (editor.errors.text.name ?? editor.errors.text.names)
            }
          />
        </SettingsRow>
        <SettingsRow>
          <LocalizedTextField
            name="descriptions"
            label={t('localizedDescription')}
            defaultValue={text.description}
            onDefaultValueChange={(description) => editor.setText({ ...text, description })}
            value={text.descriptions}
            onChange={(descriptions) => editor.setText({ ...text, descriptions })}
            isDisabled={disabled}
            multiline
            maxLength={1024}
            error={editor.errors.text.description ?? editor.errors.text.descriptions}
          />
        </SettingsRow>
        <SettingsRow
          label={t('tableColumnCreated')}
          action={
            <span className="text-sm text-muted-foreground">
              {formatDateTime(client.createdAt, locale, timeZone)}
            </span>
          }
        />
        <SettingsRow
          label={t('clientsUpdated')}
          action={
            <span className="text-sm text-muted-foreground">
              {client.updatedAt
                ? formatDateTime(client.updatedAt, locale, timeZone)
                : t('clientsNeverUpdated')}
            </span>
          }
        />
      </SettingsGroup>

      <SettingsGroup
        title={t('clientsApplicationLinksSection')}
        description={t('clientsApplicationLinksSectionHint')}
      >
        <ApplicationLinkRows
          draft={editor.advanced}
          onChange={editor.setAdvanced}
          errors={editor.errors.advanced}
          isDisabled={disabled}
        />
      </SettingsGroup>
    </ClientEditForm>
  )
}

function ClientLifecycle({ client }: { client: ConsoleClient }) {
  const t = useTranslator()
  const navigate = useNavigate()
  const { query, scope } = useClientDetail()
  const mutations = useClientMutations()
  const stateDialog = useOverlayState()
  const deleteDialog = useOverlayState()
  const consentDialog = useOverlayState()
  const [pending, setPending] = useState(false)
  const [feedback, setFeedback] = useState<RbacFeedbackState | null>(null)

  useEffect(() => setFeedback(null), [client.version])

  async function setSkipConsent(skipConsent: boolean) {
    setPending(true)
    try {
      const result = await mutations.update({
        id: client.id,
        expectedVersion: client.version,
        settings: settingsInput({ ...settingsDraftFromClient(client), skipConsent }),
      })
      consentDialog.close()
      if (!result.data?.updateClient) {
        setFeedback(mutationFeedback(result, 'missing_update_client_payload'))
        return
      }
      toast.success(t('clientsSavedToast'), {
        description: t('clientsSavedPendingWithdrawn'),
      })
    } catch {
      consentDialog.close()
      setFeedback({
        errors: [],
        failure: { kind: 'network', code: 'client_update_request_failed' },
        forbidden: false,
      })
    } finally {
      setPending(false)
    }
  }

  return (
    <SettingsGroup title={t('clientsLifecycleTitle')} tone="danger">
      {feedback ? (
        <div className="px-5 py-4">
          <RbacMutationFeedback
            feedback={feedback}
            onReload={() => void query.refresh()}
            reloadPending={query.refreshing}
          />
        </div>
      ) : null}
      {scope.update ? (
        <SettingsRow
          label={t('clientsSkipConsent')}
          description={t(
            client.skipConsent ? 'clientsSkipConsentOnHint' : 'clientsSkipConsentHint',
          )}
          action={
            client.skipConsent ? (
              <Button
                variant="destructive"
                disabled={pending}
                onClick={() => void setSkipConsent(false)}
              >
                <ShieldCheck className="size-4" aria-hidden="true" />
                {t('clientsSkipConsentDisable')}
              </Button>
            ) : (
              <OperationDialogButton
                operation={ConsoleUpdateClientDocument}
                variant="destructive"
                onOpen={consentDialog.open}
              >
                <ShieldOff className="size-4" aria-hidden="true" />
                {t('clientsSkipConsentEnable')}
              </OperationDialogButton>
            )
          }
        />
      ) : null}
      {scope.state ? (
        <SettingsRow
          label={t(client.enabled ? 'clientsDisableRow' : 'clientsEnableRow')}
          description={t(
            client.enabled ? 'clientsDisableDescription' : 'clientsEnableDescription',
          )}
          action={
            <OperationDialogButton
              operation={client.enabled ? ConsoleDisableClientDocument : ConsoleEnableClientDocument}
              variant="destructive"
              onOpen={stateDialog.open}
            >
              <Power className="size-4" aria-hidden="true" />
              {t(client.enabled ? 'clientsDisable' : 'clientsEnable')}
            </OperationDialogButton>
          }
        />
      ) : null}
      {scope.delete ? (
        <SettingsRow
          label={t('clientsDeleteRow')}
          description={t('clientsDeleteRowHint')}
          action={
            <OperationDialogButton
              operation={ConsoleDeleteClientDocument}
              variant="destructive"
              onOpen={deleteDialog.open}
            >
              <Trash2 className="size-4" aria-hidden="true" />
              {t('clientsDelete')}
            </OperationDialogButton>
          }
        />
      ) : null}
      <ClientStateDialog state={stateDialog} client={client} />
      <ConfirmationDialog
        state={consentDialog}
        title={t('clientsSkipConsentConfirmTitle')}
        description={t('clientsSkipConsentConfirmDescription')}
        confirmLabel={t('clientsSkipConsentEnable')}
        destructive
        pending={pending}
        onConfirm={() => void setSkipConsent(true)}
      />
      <ClientDeleteDialog
        state={deleteDialog}
        client={client}
        onCommitted={() => void navigate({ to: '/clients', replace: true })}
      />
    </SettingsGroup>
  )
}
