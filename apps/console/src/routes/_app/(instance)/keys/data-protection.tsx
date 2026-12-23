import { createFileRoute } from '@tanstack/react-router'
import { KeysPage } from '#/modules/instance/keys/pages/keys-page'
import { normalizeKeysSearch } from '#/modules/instance/keys/lib/keys-search'
export const Route = createFileRoute('/_app/(instance)/keys/data-protection')({
  staticData: {
    // The keys route above contributes the leading crumbs.
    breadcrumbs: [{ label: 'keysTabDataProtection' }],
  },
  validateSearch: normalizeKeysSearch,
  component: () => <KeysPage use="DATA_PROTECTION" search={Route.useSearch()} />,
})
