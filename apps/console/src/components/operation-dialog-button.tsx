import { Button } from '@unrealshadow/ui-kit/components/button'
import type { ComponentProps } from 'react'

import type { AnyDocument } from '#/lib/graphql/query-keys'
import { useConsoleStepUpGate } from '#/lib/graphql/step-up'

/**
 * Opens a dialog once its operation allows it, reauthenticating first when needed.
 * While it waits the button shows its loading state.
 */
export function OperationDialogButton({
  operation,
  onOpen,
  children,
  loading,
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
      loading={loading || gate.pending}
      onClick={() => void gate.run()}
    >
      {children}
    </Button>
  )
}
