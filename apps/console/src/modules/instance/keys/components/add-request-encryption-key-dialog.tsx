import { Button } from '@unrealshadow/ui-kit/components/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@unrealshadow/ui-kit/components/dialog'
import type { useOverlayState } from '@unrealshadow/ui-kit/hooks/use-overlay-state'
import { Plus } from 'lucide-react'
import { useState } from 'react'

import { RbacMutationFeedback } from '#/components/rbac-feedback'
import {
  ConsoleRequestEncryptionKeyAlgorithmsDocument,
  type ConsoleRequestEncryptionKeyAlgorithmsQuery,
  type ConsoleRequestEncryptionKeyAlgorithmsQueryVariables,
  type KeyAlgorithm,
} from '#/generated/graphql'
import { useConsoleQuery } from '#/lib/graphql/use-console-query'
import { useTranslator } from '#/lib/i18n'
import type { RbacFeedbackState } from '#/lib/rbac-errors'
import { mutationFeedback, networkFeedback } from '../../settings/lib/feedback'
import { useKeyMutations } from '../hooks/key-mutations'
import { AlgorithmSelect } from './algorithm-select'

const noVariables = {}


export function AddRequestEncryptionKeyDialog({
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
    ConsoleRequestEncryptionKeyAlgorithmsQuery,
    ConsoleRequestEncryptionKeyAlgorithmsQueryVariables
  >(
    ConsoleRequestEncryptionKeyAlgorithmsDocument,
    noVariables,
    true,
    'missing_request_encryption_key_algorithms',
  )
  const keys = algorithms.data?.requestEncryptionKeyAlgorithms ?? []
  // A new key is a deliberate choice: nothing is preselected.
  const [choice, setChoice] = useState<KeyAlgorithm | null>(null)
  const [pending, setPending] = useState(false)
  const [feedback, setFeedback] = useState<RbacFeedbackState | null>(null)
  const selected = keys.find((key) => key.keyAlgorithm === choice) ?? null

  async function submit() {
    if (pending || !selected) return
    setPending(true)
    setFeedback(null)
    try {
      const result = await mutations.createRequestEncryption(selected.keyAlgorithm)
      if (!result.data?.createRequestEncryptionKey) {
        setFeedback(mutationFeedback(result, 'missing_create_request_encryption_key_payload'))
        return
      }
      state.close()
      onCreated()
    } catch {
      setFeedback(networkFeedback('create_request_encryption_key_request_failed'))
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
            <DialogTitle>{t('keysAddRequestEncryption')}</DialogTitle>
            <DialogDescription>{t('keysAddRequestEncryptionDescription')}</DialogDescription>
          </DialogHeader>
          {feedback ? <RbacMutationFeedback feedback={feedback} /> : null}
          <AlgorithmSelect
            label={t('keysKeyType')}
            placeholder={t('keysChooseKeyType')}
            value={selected?.keyAlgorithm ?? null}
            onChange={(id) => setChoice(id as KeyAlgorithm)}
            isDisabled={pending || keys.length === 0}
            options={keys.map((key) => ({
              id: key.keyAlgorithm,
              name: key.keyName,
              detail: key.algorithms.join(', '),
            }))}
          />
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
