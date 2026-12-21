import { ShieldAlert } from 'lucide-react'

import type { AnyDocument } from '#/lib/graphql/query-keys'
import { useConsoleStepUpRequired } from '#/lib/graphql/step-up'
import { useTranslator } from '#/lib/i18n'

export function OperationStepUpHint({ operation }: { operation?: AnyDocument }) {
  const t = useTranslator()
  const stepUp = useConsoleStepUpRequired(operation)
  if (!stepUp) return null

  const label = t('operationStepUpRequired')
  return (
    <span className="inline-flex items-center" title={label}>
      <ShieldAlert className="size-4" aria-hidden="true" />
      <span className="sr-only"> {label}</span>
    </span>
  )
}
