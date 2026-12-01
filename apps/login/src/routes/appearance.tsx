import { createFileRoute } from '@tanstack/react-router'

import { handleAppearancePost } from '#/lib/appearance.server'

export const Route = createFileRoute('/appearance')({
  server: {
    handlers: {
      POST: ({ request }) => handleAppearancePost(request),
    },
  },
})
