import { Button } from '@unrealshadow/ui-kit/components/button'
import type { ComponentProps } from 'react'

import type { AnyDocument } from '#/lib/graphql/query-keys'
import { useConsoleStepUpGate } from '#/lib/graphql/step-up'
import { OperationStepUpHint } from './operation-step-up-hint'

/** Opens a dialog once its operation allows it, reauthenticating first when needed. */
export function OperationDialogButton({
  operation,
  onOpen,
  children,
  disabled,
  ...props
}: Omit<ComponentProps<typeof Button>, 'onClick' | 'type'> & {
  operation: AnyDocument
  onOpen: () => void
}) {
  const gate = useConsoleStepUpGate({ operation, onReady: onOpen })
  return (
    <Button
      {...props}
      type="button"
      disabled={disabled || gate.pending}
      aria-busy={gate.pending || undefined}
      onClick={() => void gate.run()}
    >
      {children}
      <OperationStepUpHint operation={operation} />
    </Button>
  )
}
