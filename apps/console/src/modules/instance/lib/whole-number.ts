import type { MessageKey } from '#/lib/i18n'

export interface SettingRange {
  min: number
  max: number
}

export interface FieldError {
  key: MessageKey
  values?: Record<string, number>
}

/** A whole number within `range`, or the reason it is not. */
export function parseWholeNumber(
  raw: string,
  range: SettingRange,
): { value: number } | { error: FieldError } {
  const trimmed = raw.trim()
  if (!/^\d+$/u.test(trimmed)) return { error: { key: 'settingsWholeNumberRequired' } }
  const value = Number(trimmed)
  if (!Number.isSafeInteger(value) || value < range.min || value > range.max) {
    return {
      error: { key: 'settingsOutOfRange', values: { min: range.min, max: range.max } },
    }
  }
  return { value }
}
