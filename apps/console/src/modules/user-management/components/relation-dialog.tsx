import type { OverlayState } from '@unrealshadow/ui-kit/hooks/use-overlay-state'
import { Button } from '@unrealshadow/ui-kit/components/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@unrealshadow/ui-kit/components/dialog'
import { cn } from '@unrealshadow/ui-kit/lib/utils'
import type { ReactNode } from 'react'

import { useTranslator, type MessageKey } from '#/lib/i18n'
import { rbacConflict } from '#/lib/rbac-errors'
import type { useRelationMutation } from '../lib/relation-mutation'
import { RbacMutationFeedback } from '#/components/rbac-feedback'

export function RelationDialog({
  state,
  mutation,
  title,
  confirm,
  danger = false,
  size = 'lg',
  disabled = false,
  children,
  error,
  onSubmit,
  onReload,
  reloadPending,
  conflictTitleKey,
  conflictDescriptionKey,
  bodyClassName,
  dialogClassName,
}: {
  state: OverlayState
  mutation: ReturnType<typeof useRelationMutation>
  title: string
  confirm: string
  danger?: boolean
  size?: 'md' | 'lg'
  disabled?: boolean
  children: ReactNode
  error?: string | null
  onSubmit: () => void
  onReload: () => void
  reloadPending: boolean
  conflictTitleKey?: MessageKey
  conflictDescriptionKey?: MessageKey
  bodyClassName?: string
  dialogClassName?: string
}) {
  const t = useTranslator()
  const { pending, feedback, setFeedback } = mutation
  return (
    <Dialog
      open={state.isOpen}
      onOpenChange={(open) => {
        if (!open && pending) return
        state.setOpen(open)
      }}
    >
      <DialogContent
        showCloseButton={!pending}
        closeLabel={t('close')}
        className={[
          size === 'lg' ? 'sm:max-w-lg' : undefined,
          dialogClassName,
        ]
          .filter(Boolean)
          .join(' ')}
      >
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        {/* DialogBody scrolls with room around its content, so focus rings of
            controls at its edges are not clipped. */}
        <DialogBody className={cn('block', bodyClassName)}>
          {children}
          {error ? (
            <p role="alert" className="mt-3 text-xs text-destructive">
              {error}
            </p>
          ) : null}
          {feedback ? (
            <div className="mt-4">
              <RbacMutationFeedback
                feedback={feedback}
                conflictTitleKey={conflictTitleKey}
                conflictDescriptionKey={conflictDescriptionKey}
                reloadPending={reloadPending}
                onReload={() => {
                  setFeedback(null)
                  onReload()
                }}
              />
            </div>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            disabled={pending}
            onClick={() => state.close()}
          >
            {t('cancel')}
          </Button>
          <Button
            type="button"
            variant={danger ? 'destructive' : 'default'}
            loading={pending}
            disabled={
              reloadPending ||
              disabled ||
              Boolean(feedback && rbacConflict(feedback.errors).conflict)
            }
            onClick={onSubmit}
          >
            {confirm}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
