import { createFileRoute, redirect } from '@tanstack/react-router'
export const Route = createFileRoute('/_app/(instance)/keys/')({
  beforeLoad: () => {
    throw redirect({ to: '/keys/signing', replace: true })
  },
})
