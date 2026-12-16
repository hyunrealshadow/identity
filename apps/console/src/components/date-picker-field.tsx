import {
  DatePickerField as SharedDatePickerField,
  type DatePickerFieldProps,
} from '@unrealshadow/ui-kit/components/date-picker'
import { useLocale, useTranslator } from '#/lib/i18n'

export function DatePickerField(
  props: Omit<DatePickerFieldProps, 'timeZone' | 'clearLabel' | 'calendarLabel' | 'locale'>,
) {
  const { timeZone, locale } = useLocale()
  const t = useTranslator()
  return (
    <SharedDatePickerField
      {...props}
      timeZone={timeZone}
      locale={locale}
      clearLabel={t('dateClear')}
      calendarLabel={t('dateOpenCalendar')}
    />
  )
}
