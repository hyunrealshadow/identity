import { Tabs, TabsList, TabsTrigger } from '@unrealshadow/ui-kit/components/tabs'
import { Link } from '@tanstack/react-router'
import type { LucideIcon } from 'lucide-react'

import { useTranslator, type MessageKey } from '#/lib/i18n'

/** Pages that head a section of an instance area. */
export type SectionPath =
  | '/settings'
  | '/settings/protocol'
  | '/settings/authentication'
  | '/settings/session'
  | '/keys/signing'
  | '/keys/request-encryption'
  | '/keys/data-protection'
  | '/keys/pseudonymization'
  | '/email'
  | '/email/policies'
  | '/email/templates'

export interface SectionTab<Path extends SectionPath = SectionPath> {
  to: Path
  label: MessageKey
  icon?: LucideIcon
}

/**
 * The tab whose path is `pathname` or contains it: a nested page such as a
 * template editor keeps its section tab selected. The first tab is the
 * section's index and is selected otherwise.
 */
export function activeSectionTab<Path extends SectionPath>(
  tabs: ReadonlyArray<SectionTab<Path>>,
  pathname: string,
): Path | undefined {
  const path = pathname.replace(/\/+$/u, '')
  const [index, ...rest] = tabs
  const nested = [...rest]
    .sort((a, b) => b.to.length - a.to.length)
    .find((tab) => path.endsWith(tab.to) || path.includes(`${tab.to}/`))
  return nested?.to ?? index?.to
}

/** The row of links between an instance area's sections. */
export function SectionTabs<Tab extends SectionTab>({
  label,
  tabs,
  pathname,
}: {
  label: string
  tabs: ReadonlyArray<Tab>
  pathname: string
}) {
  const t = useTranslator()
  const current = activeSectionTab<SectionPath>(tabs, pathname)
  return (
    <Tabs value={current ?? null} className="mb-6">
      <TabsList aria-label={label}>
        {tabs.map((tab) => {
          const Icon = tab.icon
          const active = tab.to === current
          return (
            <TabsTrigger
              key={tab.to}
              value={tab.to}
              nativeButton={false}
              aria-current={active ? 'page' : undefined}
              render={<Link to={tab.to} />}
            >
              {Icon ? <Icon aria-hidden="true" /> : null}
              {t(tab.label)}
            </TabsTrigger>
          )
        })}
      </TabsList>
    </Tabs>
  )
}
