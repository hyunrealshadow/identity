import { Button } from '@unrealshadow/ui-kit/components/button'
import type { ComponentProps } from 'react'

import type { AnyDocument } from '#/lib/graphql/query-keys'
import { useDialogPreflight } from '#/lib/graphql/use-dialog-preflight'
import { OperationStepUpHint } from './operation-step-up-hint'

export function OperationDialogButton({
  operation,
  onOpen,
  children,
  ...props
}: Omit<ComponentProps<typeof Button>, 'onClick' | 'type'> & {
  operation: AnyDocument
  onOpen: () => void
}) {
  const open = useDialogPreflight()
  return (
    <Button {...props} type="button" onClick={() => open(operation, onOpen)}>
      {children}
      <OperationStepUpHint operation={operation} />
    </Button>
  )
}
