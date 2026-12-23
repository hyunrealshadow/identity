import { createFileRoute } from '@tanstack/react-router'

import { PseudonymsPage } from '#/modules/instance/pseudonyms/pages/pseudonyms-page'

export const Route = createFileRoute('/_app/(audit)/pseudonyms/')({
  staticData: {
    breadcrumbs: [
      { label: 'navAudit', link: false },
      { label: 'navPseudonyms', to: '/pseudonyms' },
    ],
  },
  component: PseudonymsPage,
})
