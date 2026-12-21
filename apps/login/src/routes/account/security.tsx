import { createFileRoute } from '@tanstack/react-router'

import { SecurityPageView } from '#/modules/account/pages/security-page'

export const Route = createFileRoute('/account/security')({
  component: SecurityPageView,
})
