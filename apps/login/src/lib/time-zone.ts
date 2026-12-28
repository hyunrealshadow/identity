import {
  BROWSER_TIME_ZONE_VALUE,
  UTC_TIME_ZONE,
  browserTimeZone,
  initialTimeZoneValues,
  isValidTimeZone,
  timeZoneSelectionValue,
  timeZoneValues,
} from '@unrealshadow/ui-kit/components/time-zone-select'
import { useSyncExternalStore } from 'react'

export {
  BROWSER_TIME_ZONE_VALUE,
  UTC_TIME_ZONE,
  browserTimeZone,
  initialTimeZoneValues,
  isValidTimeZone,
  timeZoneSelectionValue,
  timeZoneValues,
}

/**
 * Browser detection is a display fallback, never a saved preference. An
 * explicit IANA zone always wins; an unsupported saved value follows the
 * browser, and an unusable browser value falls back to UTC.
 */
export function resolveAccountTimeZone(
  preference: string | null | undefined,
  browserZone: string | null | undefined = browserTimeZone(),
) {
  const explicit = typeof preference === 'string' ? preference.trim() : ''
  if (isValidTimeZone(explicit)) return explicit
  const browser = typeof browserZone === 'string' ? browserZone.trim() : ''
  return isValidTimeZone(browser) ? browser : UTC_TIME_ZONE
}

export function timeZonePreferenceValue(value: string | null | undefined) {
  const normalized = value?.trim()
  return !normalized || normalized === BROWSER_TIME_ZONE_VALUE ? null : normalized
}

export function safeTimeZone(value: string | null | undefined) {
  return isValidTimeZone(value) ? value.trim() : UTC_TIME_ZONE
}

export function formatAccountDate(
  value: string | number | Date,
  locale: string,
  timeZone: string,
  options: Intl.DateTimeFormatOptions,
) {
  const date = validDate(value)
  if (!date) return ''
  return new Intl.DateTimeFormat(locale, {
    ...options,
    timeZone: safeTimeZone(timeZone),
  }).format(date)
}

export function formatAccountExactDateTime(
  value: string | number | Date,
  locale: string,
  timeZone: string,
) {
  return formatAccountDate(value, locale, timeZone, {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
}

export function formatRecentActivity(
  value: string | number | Date,
  locale: string,
  timeZone: string,
  now: string | number | Date = new Date(),
) {
  const date = validDate(value)
  const current = validDate(now) ?? new Date()
  if (!date) return ''
  const zone = safeTimeZone(timeZone)
  const dateDay = zonedDayNumber(date, zone)
  const currentDay = zonedDayNumber(current, zone)

  if (dateDay === currentDay) {
    return formatAccountDate(date, locale, zone, {
      hour: '2-digit',
      minute: '2-digit',
    })
  }

  const dayDifference = currentDay - dateDay
  if (dayDifference === 1) {
    return new Intl.RelativeTimeFormat(locale, { numeric: 'auto' })
      .format(-1, 'day')
  }
  if (dayDifference > 1 && dayDifference < 7) {
    return formatAccountDate(date, locale, zone, { weekday: 'short' })
  }

  const sameYear = zonedDateParts(date, zone).year
    === zonedDateParts(current, zone).year
  if (sameYear) {
    return formatAccountDate(date, locale, zone, {
      month: 'short',
      day: 'numeric',
    })
  }
  return formatAccountDate(date, locale, zone, { dateStyle: 'medium' })
}

export function zonedDateParts(value: Date, timeZone: string) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: safeTimeZone(timeZone),
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(value)
  const numberPart = (type: string) =>
    Number(parts.find((part) => part.type === type)?.value ?? 0)
  return {
    year: numberPart('year'),
    month: numberPart('month'),
    day: numberPart('day'),
  }
}

function zonedDayNumber(value: Date, timeZone: string) {
  const { year, month, day } = zonedDateParts(value, timeZone)
  return Math.floor(Date.UTC(year, month - 1, day) / 86_400_000)
}

function validDate(value: string | number | Date) {
  const date = value instanceof Date ? value : new Date(value)
  return Number.isNaN(date.getTime()) ? undefined : date
}

function subscribeToBrowserTimeZone(notify: () => void) {
  window.addEventListener('focus', notify)
  document.addEventListener('visibilitychange', notify)
  return () => {
    window.removeEventListener('focus', notify)
    document.removeEventListener('visibilitychange', notify)
  }
}

/** Hydrates with UTC, then follows the browser unless an explicit zone is set. */
export function useAccountTimeZone(preference?: string | null) {
  const browserZone = useSyncExternalStore(
    subscribeToBrowserTimeZone,
    browserTimeZone,
    () => UTC_TIME_ZONE,
  )
  return resolveAccountTimeZone(preference, browserZone)
}
