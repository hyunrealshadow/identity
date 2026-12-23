import { createFileRoute } from '@tanstack/react-router'
import { KeysPage } from '#/modules/instance/keys/pages/keys-page'
import { normalizeKeysSearch } from '#/modules/instance/keys/lib/keys-search'
export const Route = createFileRoute('/_app/(instance)/keys/signing')({
  staticData: {
    // The keys route above contributes the leading crumbs.
    breadcrumbs: [{ label: 'keysTabSigning' }],
  },
  validateSearch: normalizeKeysSearch,
  component: () => <KeysPage use="SIGNING" search={Route.useSearch()} />,
})
