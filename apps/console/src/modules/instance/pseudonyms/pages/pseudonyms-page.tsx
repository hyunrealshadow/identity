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

import { AsyncState } from '#/components/async-state'
import { CopyableValue } from '#/components/copy-button'
import { PageHeader } from '#/components/page-header'
import { RbacMutationFeedback } from '#/components/rbac-feedback'
import { RbacAccessRestricted } from '#/components/role-access'
import { TextLink } from '#/components/text-link'
import { ConsoleWorkspaceGate } from '#/components/workspace-gate'
import type {
  ConsoleGeneratePseudonymsMutation,
  ConsoleResolvePseudonymMutation,
  PseudonymSubjectKind,
} from '#/generated/graphql'
import { formatDateTime } from '#/lib/format'
import { useLocale, useTranslator, type MessageKey } from '#/lib/i18n'
import { rbacFieldErrors, type RbacFeedbackState } from '#/lib/rbac-errors'
import { useWorkspace } from '#/lib/workspace'
import { KeyStatusChip } from '../../keys/components/key-status'
import { mutationFeedback, networkFeedback } from '../../settings/lib/feedback'
import { usePseudonymMutations } from '../hooks/pseudonym-mutations'
import { canConvertPseudonyms } from '../lib/pseudonym-scope'

type Generated = ConsoleGeneratePseudonymsMutation['generatePseudonyms']
type Resolved = ConsoleResolvePseudonymMutation['resolvePseudonym']
type Conversion = { generated: Generated } | { resolved: Resolved }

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
  if (!canConvertPseudonyms(permissions)) {
    return (
      <RbacAccessRestricted
        title="pseudonymsNoAccessTitle"
        description="pseudonymsNoAccessDescription"
        onBack={() => void navigate({ to: '/' })}
        backLabel="goHome"
      />
    )
  }
  return <PseudonymConverter />
}

/** One field converts both ways: what is entered decides the direction. */
function PseudonymConverter() {
  const t = useTranslator()
  const mutations = usePseudonymMutations()
  const inputId = useId()
  const hintId = useId()
  const errorId = useId()
  const [value, setValue] = useState('')
  const [error, setError] = useState<string>()
  const [feedback, setFeedback] = useState<RbacFeedbackState | null>(null)
  const [conversion, setConversion] = useState<Conversion | null>(null)
  const [pending, setPending] = useState(false)

  function clearOutcome() {
    setError(undefined)
    setFeedback(null)
    setConversion(null)
  }

  async function convert() {
    if (pending) return
    clearOutcome()
    const entered = value.trim()
    if (!entered) {
      setError(t('pseudonymsInputRequired'))
      return
    }
    setPending(true)
    try {
      if (entered.startsWith('hmac:')) {
        const result = await mutations.resolve(entered)
        if (result.data?.resolvePseudonym) {
          setConversion({ resolved: result.data.resolvePseudonym })
        } else {
          reject(result, 'pseudonym', 'missing_resolve_pseudonym_payload')
        }
      } else {
        const result = await mutations.generate(entered)
        if (result.data?.generatePseudonyms) {
          setConversion({ generated: result.data.generatePseudonyms })
        } else {
          reject(result, 'id', 'missing_generate_pseudonyms_payload')
        }
      }
    } catch {
      setFeedback(networkFeedback('pseudonym_conversion_request_failed'))
    } finally {
      setPending(false)
    }
  }

  function reject(result: Parameters<typeof mutationFeedback>[0], field: string, code: string) {
    const message = rbacFieldErrors(result.errors)[field]
    if (message) setError(message)
    else setFeedback(mutationFeedback(result, code))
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
              void convert()
            }}
          >
            <Field data-invalid={error ? true : undefined}>
              <FieldLabel htmlFor={inputId}>{t('pseudonymsInputLabel')}</FieldLabel>
              <div className="flex flex-col gap-2 sm:flex-row">
                <Input
                  id={inputId}
                  name="value"
                  value={value}
                  onChange={(event) => {
                    setValue(event.currentTarget.value)
                    clearOutcome()
                  }}
                  className="font-mono"
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  disabled={pending}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? `${hintId} ${errorId}` : hintId}
                />
                <Button type="submit" className="shrink-0" loading={pending}>
                  {t('pseudonymsConvert')}
                </Button>
              </div>
              <FieldDescription id={hintId}>{t('pseudonymsInputHint')}</FieldDescription>
              {error ? <FieldError id={errorId}>{error}</FieldError> : null}
            </Field>
          </form>
        </CardContent>
      </Card>
      <div aria-live="polite">
        {conversion ? (
          'resolved' in conversion ? (
            <ResolvedSubject resolved={conversion.resolved} />
          ) : (
            <GeneratedPseudonyms generated={conversion.generated} />
          )
        ) : null}
      </div>
    </div>
  )
}

function ResolvedSubject({ resolved }: { resolved: Resolved }) {
  const t = useTranslator()
  const { kind, keyId, subjectId } = resolved
  if (!subjectId) {
    return (
      <AsyncState
        kind="empty"
        title={t('pseudonymsNoMatchTitle')}
        description={t('pseudonymsNoMatchDescription')}
      />
    )
  }
  return (
    <ResultCard title={t('pseudonymsResolvedTitle')}>
      <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[max-content_minmax(0,1fr)] sm:items-center">
        <dt className="text-muted-foreground">{t('pseudonymsKind')}</dt>
        <dd>{t(KIND_LABELS[kind])}</dd>
        <dt className="text-muted-foreground">{t('pseudonymsSubjectId')}</dt>
        <dd className="flex min-w-0 flex-wrap items-center gap-3">
          <CopyableValue value={subjectId} label={t('pseudonymsSubjectId')} />
          {kind === 'USER' ? (
            <TextLink to="/users/$userId" params={{ userId: subjectId }}>
              {t('pseudonymsViewUser')}
            </TextLink>
          ) : null}
        </dd>
        <dt className="text-muted-foreground">{t('keysColumnKeyId')}</dt>
        <dd>
          <CopyableValue value={keyId} label={t('keysColumnKeyId')} />
        </dd>
      </dl>
    </ResultCard>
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
