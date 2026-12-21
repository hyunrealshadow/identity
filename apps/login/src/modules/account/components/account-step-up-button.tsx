import { Button } from '@unrealshadow/ui-kit/components/button'
import type { ComponentProps } from 'react'

import { ErrorAlert } from '#/components/form-alert'
import { useAccountStepUpGate } from '#/modules/account/components/account-step-up'

/** Opens an account dialog once its action allows it, reauthenticating first when needed. */
export function AccountStepUpButton({
  action,
  onOpen,
  children,
  variant = 'outline',
  ...props
}: Omit<ComponentProps<typeof Button>, 'onClick' | 'type' | 'loading'> & {
  action: string
  onOpen: (context: { resumed: boolean }) => void
}) {
  const gate = useAccountStepUpGate({ operation: action, onReady: onOpen })
  return (
    <div className="grid justify-items-end gap-2">
      <Button
        {...props}
        type="button"
        variant={variant}
        loading={gate.pending}
        onClick={() => void gate.run()}
      >
        {children}
      </Button>
      {gate.error ? <ErrorAlert animated={false} message={gate.error} /> : null}
    </div>
  )
}
