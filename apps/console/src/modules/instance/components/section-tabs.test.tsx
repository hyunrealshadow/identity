import { screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { renderWithLocale } from '#/test/render'
import { SectionTabs, type SectionTab } from './section-tabs'

vi.mock('@tanstack/react-router', async () => {
  const React = await import('react')
  return {
    Link: ({
      children,
      to,
      ...props
    }: {
      children?: import('react').ReactNode
      to: string
    } & React.AnchorHTMLAttributes<HTMLAnchorElement>) =>
      React.createElement('a', { ...props, href: to }, children),
  }
})

const email: SectionTab[] = [
  { to: '/email', label: 'emailTabDelivery' },
  { to: '/email/templates', label: 'emailTabTemplates' },
]

describe('SectionTabs rendering', () => {
  it('renders ui-kit tablist semantics with link hrefs and marks the active tab', () => {
    renderWithLocale(
      <SectionTabs
        label="Email sections"
        tabs={email}
        pathname="/console/email/templates/sign-in-code"
      />,
    )

    expect(screen.getByRole('tablist', { name: 'Email sections' })).toBeTruthy()
    const deliveryTab = screen.getByRole('tab', { name: 'Delivery' })
    const templatesTab = screen.getByRole('tab', { name: 'Templates' })
    expect(deliveryTab.getAttribute('href')).toBe('/email')
    expect(deliveryTab.getAttribute('aria-selected')).toBe('false')
    expect(deliveryTab.getAttribute('aria-current')).toBeNull()
    expect(templatesTab.getAttribute('href')).toBe('/email/templates')
    expect(templatesTab.getAttribute('aria-selected')).toBe('true')
    expect(templatesTab.getAttribute('aria-current')).toBe('page')
  })
})
