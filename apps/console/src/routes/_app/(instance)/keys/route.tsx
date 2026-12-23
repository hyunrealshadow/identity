import { createFileRoute } from '@tanstack/react-router'
import { KeysShell } from '#/modules/instance/keys/components/keys-shell'
export const Route = createFileRoute('/_app/(instance)/keys')({
  staticData: {
    breadcrumbs: [
      { label: 'navInstance', link: false },
      { label: 'keysTitle', to: '/keys' },
    ],
  },
  component: KeysShell,
})
