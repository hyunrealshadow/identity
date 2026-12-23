import { Badge } from '@unrealshadow/ui-kit/components/badge'
import { Button } from '@unrealshadow/ui-kit/components/button'
import { Card, CardContent } from '@unrealshadow/ui-kit/components/card'
import {
  Field,
  FieldDescription,
  FieldError,
  FieldLabel,
} from '@unrealshadow/ui-kit/components/field'
import { Input } from '@unrealshadow/ui-kit/components/input'
import { useNavigate } from '@tanstack/react-router'
import { useId, useState, type ReactNode } from 'react'

import { CopyableValue } from '#/components/copy-button'
import { PageHeader } from '#/components/page-header'
import { RbacMutationFeedback } from '#/components/rbac-feedback'
import { RbacAccessRestricted } from '#/components/role-access'
import { ConsoleWorkspaceGate } from '#/components/workspace-gate'
import type {
  ConsoleGeneratePseudonymsMutation,
  PseudonymSubjectKind,
} from '#/generated/graphql'
import { fieldAffordance } from '#/lib/graphql/affordances'
import { formatDateTime } from '#/lib/format'
import { useLocale, useTranslator, type MessageKey } from '#/lib/i18n'
import { rbacFieldErrors, type RbacFeedbackState } from '#/lib/rbac-errors'
import { useWorkspace } from '#/lib/workspace'
import { KeyStatusChip } from '../../keys/components/key-status'
import { mutationFeedback, networkFeedback } from '../../lib/feedback'
import { PseudonymSubjectPicker } from '../components/pseudonym-subject-picker'
import { usePseudonymMutations } from '../hooks/pseudonym-mutations'
import { canGeneratePseudonyms } from '../lib/pseudonym-scope'

type Generated = ConsoleGeneratePseudonymsMutation['generatePseudonyms']
const KIND_LABELS: Record<PseudonymSubjectKind, MessageKey> = {
  USER: 'pseudonymsKindUser',
  SESSION: 'pseudonymsKindSession',
}

export function PseudonymsPage() {
  const t = useTranslator()
  return (
    <>
      <PageHeader title={t('pseudonymsTitle')} description={t('pseudonymsDescription')} />
      <ConsoleWorkspaceGate>
        <PseudonymsContent />
      </ConsoleWorkspaceGate>
    </>
  )
}

function PseudonymsContent() {
  const navigate = useNavigate()
  const permissions = useWorkspace().data?.effectivePermissions
  if (!canGeneratePseudonyms(permissions)) {
    return (
      <RbacAccessRestricted
        title="pseudonymsNoAccessTitle"
        description="pseudonymsNoAccessDescription"
        onBack={() => void navigate({ to: '/' })}
        backLabel="goHome"
      />
    )
  }
  const canBrowse = fieldAffordance(permissions, 'query', 'users')
  const canBrowseSessions = canBrowse && fieldAffordance(permissions, 'User', 'sessions')
  return (
    <PseudonymGenerator
      key={`${canBrowse}-${canBrowseSessions}`}
      canBrowse={canBrowse}
      canBrowseSessions={canBrowseSessions}
    />
  )
}

function PseudonymGenerator({
  canBrowse,
  canBrowseSessions,
}: {
  canBrowse: boolean
  canBrowseSessions: boolean
}) {
  const t = useTranslator()
  const mutations = usePseudonymMutations()
  const inputId = useId()
  const hintId = useId()
  const errorId = useId()
  const [manual, setManual] = useState(false)
  const [value, setValue] = useState('')
  const usePicker = canBrowse && !manual
  const [error, setError] = useState<string>()
  const [feedback, setFeedback] = useState<RbacFeedbackState | null>(null)
  const [generated, setGenerated] = useState<Generated | null>(null)
  const [pending, setPending] = useState(false)

  function clearOutcome() {
    setError(undefined)
    setFeedback(null)
    setGenerated(null)
  }

  function selectSubject(id: string) {
    setValue(id)
    clearOutcome()
  }

  async function generate() {
    if (pending) return
    clearOutcome()
    const entered = value.trim()
    if (!entered) {
      setError(t('pseudonymsInputRequired'))
      return
    }
    setPending(true)
    try {
      const result = await mutations.generate(entered)
      if (result.data?.generatePseudonyms) {
        setGenerated(result.data.generatePseudonyms)
      } else {
        const message = rbacFieldErrors(result.errors).id
        if (message) setError(message)
        else setFeedback(mutationFeedback(result, 'missing_generate_pseudonyms_payload'))
      }
    } catch {
      setFeedback(networkFeedback('pseudonym_generation_request_failed'))
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="space-y-6">
      {feedback ? <RbacMutationFeedback feedback={feedback} /> : null}
      <Card className="console-card border border-border">
        <CardContent>
          <form
            noValidate
            aria-busy={pending}
            onSubmit={(event) => {
              event.preventDefault()
              void generate()
            }}
          >
            <div className="space-y-4">
              {usePicker ? (
                <PseudonymSubjectPicker
                  canBrowseSessions={canBrowseSessions}
                  onSelect={selectSubject}
                  disabled={pending}
                />
              ) : (
                <Field data-invalid={error ? true : undefined}>
                  <FieldLabel htmlFor={inputId}>{t('pseudonymsInputLabel')}</FieldLabel>
                  <Input
                    id={inputId}
                    name="id"
                    value={value}
                    onChange={(event) => selectSubject(event.currentTarget.value)}
                    className="font-mono"
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    disabled={pending}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? `${hintId} ${errorId}` : hintId}
                  />
                  <FieldDescription id={hintId}>{t('pseudonymsInputHint')}</FieldDescription>
                  {error ? <FieldError id={errorId}>{error}</FieldError> : null}
                </Field>
              )}
              {usePicker && error ? (
                <p role="alert" className="text-sm text-destructive">{error}</p>
              ) : null}
              <div className="flex flex-wrap items-center gap-2">
                <Button type="submit" loading={pending} disabled={usePicker && !value}>
                  {t('pseudonymsGenerate')}
                </Button>
                {canBrowse ? (
                  <Button
                    type="button"
                    variant="ghost"
                    disabled={pending}
                    onClick={() => {
                      setManual(!manual)
                      selectSubject('')
                    }}
                  >
                    {t(usePicker ? 'pseudonymsEnterId' : 'pseudonymsBrowse')}
                  </Button>
                ) : null}
              </div>
            </div>
          </form>
        </CardContent>
      </Card>
      <div aria-live="polite">
        {generated ? <GeneratedPseudonyms generated={generated} /> : null}
      </div>
    </div>
  )
}

function GeneratedPseudonyms({ generated }: { generated: Generated }) {
  const t = useTranslator()
  const { locale, timeZone } = useLocale()
  return (
    <ResultCard
      title={t('pseudonymsGeneratedTitle')}
      badge={t(KIND_LABELS[generated.kind])}
      description={t('pseudonymsGeneratedHint')}
    >
      <ul className="space-y-4">
        {generated.pseudonyms.map((pseudonym) => (
          <li key={pseudonym.keyId} className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <KeyStatusChip
                use="PSEUDONYMIZATION"
                status={pseudonym.keyStatus}
                inUse={pseudonym.current}
              />
              <span>
                {t('pseudonymsKeyCreated', {
                  time: formatDateTime(pseudonym.keyCreatedAt, locale, timeZone),
                })}
              </span>
            </div>
            <CopyableValue
              value={pseudonym.value}
              label={t('pseudonymsPseudonym')}
              layout="block"
            />
          </li>
        ))}
      </ul>
    </ResultCard>
  )
}

function ResultCard({
  title,
  badge,
  description,
  children,
}: {
  title: string
  badge?: string
  description?: string
  children: ReactNode
}) {
  return (
    <Card className="console-card border border-border">
      <CardContent className="space-y-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-semibold tracking-tight">{title}</h2>
            {badge ? <Badge variant="secondary">{badge}</Badge> : null}
          </div>
          {description ? (
            <p className="mt-1 text-sm leading-6 text-muted-foreground">{description}</p>
          ) : null}
        </div>
        {children}
      </CardContent>
    </Card>
  )
}
