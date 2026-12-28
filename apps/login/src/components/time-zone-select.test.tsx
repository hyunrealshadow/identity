// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import {
  TimeZoneSelect,
  TimeZoneSelectField,
} from '@unrealshadow/ui-kit/components/time-zone-select'
import { UiLabelsProvider } from '@unrealshadow/ui-kit/lib/labels'
import { useState } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'

afterEach(() => {
  cleanup()
})

function posted(name: string) {
  return new FormData(screen.getByRole('form') as HTMLFormElement).get(name)
}

describe('TimeZoneSelectField', () => {
  it('uses UiLabelsProvider labels, posts browser by default, and updates form value on selection', async () => {
    render(
      <UiLabelsProvider
        labels={{
          timeZoneBrowser: '跟随系统',
          timeZoneLocal: '本地时区',
          timeZoneSearch: '搜索城市、时区或 UTC 偏移',
          timeZoneEmpty: '没有匹配的时区',
        }}
      >
        <form aria-label="Profile">
          <TimeZoneSelectField
            name="zone_info"
            label="时区"
            locale="zh-CN"
            error="Invalid time zone"
          />
        </form>
      </UiLabelsProvider>,
    )

    const trigger = screen.getByRole('combobox', { name: '时区' })
    expect(trigger.textContent).toContain('跟随系统')
    expect(trigger.getAttribute('aria-invalid')).toBe('true')
    const errorId = trigger.getAttribute('aria-describedby')
    expect(errorId).toBeTruthy()
    expect(document.getElementById(errorId!)?.textContent).toBe('Invalid time zone')
    expect(posted('zone_info')).toBe('browser')

    fireEvent.click(trigger)
    const search = await screen.findByPlaceholderText('搜索城市、时区或 UTC 偏移')
    fireEvent.change(search, { target: { value: '协调世界时' } })

    const utcOption = await screen.findByRole('option', { name: /^协调世界时/ })
    fireEvent.click(utcOption)

    await waitFor(() => {
      expect(posted('zone_info')).toBe('UTC')
    })
  })
})

describe('TimeZoneSelect', () => {
  it('supports controlled value and hides follow-system option when allowBrowser is false', async () => {
    const onValueChange = vi.fn()
    function ControlledFixture() {
      const [value, setValue] = useState<string>('')
      return (
        <TimeZoneSelect
          aria-label="Time zone"
          value={value}
          onValueChange={(next) => {
            setValue(next)
            onValueChange(next)
          }}
          allowBrowser={false}
          placeholder="Choose a zone"
          browserLabel="Follow system"
        />
      )
    }

    render(<ControlledFixture />)
    const trigger = screen.getByRole('combobox', { name: 'Time zone' })
    expect(trigger.textContent).toContain('Choose a zone')

    fireEvent.click(trigger)
    const utcOption = await screen.findByRole('option', { name: /^Coordinated Universal Time/ })
    expect(screen.queryByRole('option', { name: /Follow system/ })).toBeNull()

    fireEvent.click(utcOption)
    await waitFor(() => {
      expect(onValueChange).toHaveBeenCalledWith('UTC')
    })
  })
})
