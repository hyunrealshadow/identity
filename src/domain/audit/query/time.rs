//! Resolving occurred_at comparisons, ranges and date math in the viewer's time zone.

use super::*;

pub(super) fn build_occurred_at_cmp(
    op: CmpOp,
    raw: &str,
    reference_now: Timestamp,
    tz: &TimeZoneRules,
) -> Result<AuditQueryExpr, AuditQueryError> {
    let parsed = parse_time_value(raw, reference_now, tz)?;
    let (min, max) = match (op, parsed) {
        (CmpOp::Gte, ParsedTimeValue::Exact(t)) => (
            Some(AuditTimeBound {
                instant: t,
                inclusive: true,
            }),
            None,
        ),
        (CmpOp::Gt, ParsedTimeValue::Exact(t)) => (
            Some(AuditTimeBound {
                instant: t,
                inclusive: false,
            }),
            None,
        ),
        (CmpOp::Lte, ParsedTimeValue::Exact(t)) => (
            None,
            Some(AuditTimeBound {
                instant: t,
                inclusive: true,
            }),
        ),
        (CmpOp::Lt, ParsedTimeValue::Exact(t)) => (
            None,
            Some(AuditTimeBound {
                instant: t,
                inclusive: false,
            }),
        ),
        (CmpOp::Gte, ParsedTimeValue::CalendarDay { start, .. }) => (
            Some(AuditTimeBound {
                instant: start,
                inclusive: true,
            }),
            None,
        ),
        (CmpOp::Gt, ParsedTimeValue::CalendarDay { next_day_start, .. }) => (
            Some(AuditTimeBound {
                instant: next_day_start,
                inclusive: true,
            }),
            None,
        ),
        (CmpOp::Lte, ParsedTimeValue::CalendarDay { next_day_start, .. }) => (
            None,
            Some(AuditTimeBound {
                instant: next_day_start,
                inclusive: false,
            }),
        ),
        (CmpOp::Lt, ParsedTimeValue::CalendarDay { start, .. }) => (
            None,
            Some(AuditTimeBound {
                instant: start,
                inclusive: false,
            }),
        ),
    };
    Ok(AuditQueryExpr::OccurredAtRange { min, max })
}

pub(super) fn build_occurred_at_range(
    min_term: &TermValue,
    min_inclusive: bool,
    max_term: &TermValue,
    max_inclusive: bool,
    reference_now: Timestamp,
    tz: &TimeZoneRules,
) -> Result<AuditQueryExpr, AuditQueryError> {
    let min_val = if min_term.is_bare_star() {
        None
    } else {
        Some(parse_time_value(&min_term.text(), reference_now, tz)?)
    };
    let max_val = if max_term.is_bare_star() {
        None
    } else {
        Some(parse_time_value(&max_term.text(), reference_now, tz)?)
    };

    let min = match min_val {
        None => None,
        Some(ParsedTimeValue::Exact(t)) => Some(AuditTimeBound {
            instant: t,
            inclusive: min_inclusive,
        }),
        Some(ParsedTimeValue::CalendarDay {
            start,
            next_day_start,
        }) => Some(AuditTimeBound {
            instant: if min_inclusive { start } else { next_day_start },
            inclusive: true,
        }),
    };

    let max = match max_val {
        None => None,
        Some(ParsedTimeValue::Exact(t)) => Some(AuditTimeBound {
            instant: t,
            inclusive: max_inclusive,
        }),
        Some(ParsedTimeValue::CalendarDay {
            start,
            next_day_start,
        }) => Some(AuditTimeBound {
            instant: if max_inclusive { next_day_start } else { start },
            inclusive: false,
        }),
    };

    if let (Some(lower), Some(upper)) = (min, max)
        && (lower.instant > upper.instant
            || (lower.instant == upper.instant && (!lower.inclusive || !upper.inclusive)))
    {
        return Err(AuditQueryError::InvalidDateValue {
            value: format!("{} TO {}", min_term.text(), max_term.text()),
        });
    }

    Ok(AuditQueryExpr::OccurredAtRange { min, max })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ParsedTimeValue {
    Exact(Timestamp),
    CalendarDay {
        start: Timestamp,
        next_day_start: Timestamp,
    },
}

pub(super) fn parse_time_value(
    raw: &str,
    reference_now: Timestamp,
    tz: &TimeZoneRules,
) -> Result<ParsedTimeValue, AuditQueryError> {
    if raw == "now" || raw.starts_with("now+") || raw.starts_with("now-") || raw.starts_with("now/")
    {
        return parse_date_math(raw, reference_now, tz).map(ParsedTimeValue::Exact);
    }

    let invalid = || AuditQueryError::InvalidDateValue {
        value: raw.to_owned(),
    };
    if raw.len() == 10
        && raw.as_bytes().get(4) == Some(&b'-')
        && raw.as_bytes().get(7) == Some(&b'-')
        && let Ok(date) = Date::strptime("%Y-%m-%d", raw)
    {
        let next_day = date.tomorrow().map_err(|_| invalid())?;
        return Ok(ParsedTimeValue::CalendarDay {
            start: local_midnight(tz, date).ok_or_else(invalid)?,
            next_day_start: local_midnight(tz, next_day).ok_or_else(invalid)?,
        });
    }

    // Timestamps always carry a full date and an offset; other spellings the
    // parser understands are not part of the query language.
    if raw.as_bytes().get(4) == Some(&b'-') && !raw.contains('[') {
        if let Ok(instant) = raw.parse::<Timestamp>() {
            return Ok(ParsedTimeValue::Exact(instant));
        }
        if let Ok(instant) = Timestamp::strptime("%Y-%m-%dT%H:%M:%S%.f%z", raw) {
            return Ok(ParsedTimeValue::Exact(instant));
        }
    }

    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(local) = DateTime::strptime(fmt, raw) {
            return first_instant(tz, local)
                .map(ParsedTimeValue::Exact)
                .ok_or_else(invalid);
        }
    }

    Err(AuditQueryError::InvalidDateValue {
        value: raw.to_owned(),
    })
}

pub(super) fn parse_date_math(
    raw: &str,
    reference_now: Timestamp,
    tz: &TimeZoneRules,
) -> Result<Timestamp, AuditQueryError> {
    let mut rest = raw
        .strip_prefix("now")
        .ok_or_else(|| AuditQueryError::InvalidDateValue {
            value: raw.to_owned(),
        })?;
    let mut current = reference_now;

    while let Some(sign) = rest.chars().next().filter(|c| *c == '+' || *c == '-') {
        rest = &rest[1..];
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            return Err(AuditQueryError::InvalidDateValue {
                value: raw.to_owned(),
            });
        }
        let amount: u32 =
            rest[..digits_len]
                .parse()
                .map_err(|_| AuditQueryError::InvalidDateValue {
                    value: raw.to_owned(),
                })?;
        rest = &rest[digits_len..];
        let (unit, unit_len) = if rest.starts_with("ms") {
            ("ms", 2)
        } else if let Some(ch) = rest.chars().next() {
            (&rest[..ch.len_utf8()], ch.len_utf8())
        } else {
            return Err(AuditQueryError::InvalidDateValue {
                value: raw.to_owned(),
            });
        };
        rest = &rest[unit_len..];
        current = apply_date_math_offset(current, tz, sign == '+', amount, unit, raw)?;
    }

    if let Some(after_slash) = rest.strip_prefix('/') {
        let mut chars = after_slash.chars();
        let unit = chars
            .next()
            .ok_or_else(|| AuditQueryError::InvalidDateValue {
                value: raw.to_owned(),
            })?;
        if chars.next().is_some() {
            return Err(AuditQueryError::InvalidDateValue {
                value: raw.to_owned(),
            });
        }
        current = floor_date_unit(current, tz, unit, raw)?;
        rest = "";
    }

    if !rest.is_empty() {
        return Err(AuditQueryError::InvalidDateValue {
            value: raw.to_owned(),
        });
    }

    Ok(current)
}

pub(super) fn apply_date_math_offset(
    instant: Timestamp,
    tz: &TimeZoneRules,
    add: bool,
    amount: u32,
    unit: &str,
    raw: &str,
) -> Result<Timestamp, AuditQueryError> {
    let invalid = || AuditQueryError::InvalidDateValue {
        value: raw.to_owned(),
    };
    let amount = if add {
        i64::from(amount)
    } else {
        -i64::from(amount)
    };
    // Days and longer are calendar arithmetic in the viewer's time zone.
    let calendar = match unit {
        "ms" | "s" | "m" | "h" => {
            let duration = match unit {
                "ms" => SignedDuration::from_millis(amount),
                "s" => SignedDuration::from_secs(amount),
                "m" => SignedDuration::from_mins(amount),
                _ => SignedDuration::from_hours(amount),
            };
            return instant.checked_add(duration).map_err(|_| invalid());
        }
        "d" => Span::new().try_days(amount),
        "w" => Span::new().try_weeks(amount),
        "M" => Span::new().try_months(amount),
        "y" => Span::new().try_years(amount),
        _ => return Err(invalid()),
    }
    .map_err(|_| invalid())?;
    let local = tz
        .to_datetime(instant)
        .checked_add(calendar)
        .map_err(|_| invalid())?;
    first_instant(tz, local).ok_or_else(invalid)
}

pub(super) fn floor_date_unit(
    instant: Timestamp,
    tz: &TimeZoneRules,
    unit: char,
    raw: &str,
) -> Result<Timestamp, AuditQueryError> {
    let local = tz.to_datetime(instant);
    let (date, time) = (local.date(), local.time());
    match unit {
        's' => first_instant(tz, date.at(time.hour(), time.minute(), time.second(), 0)),
        'm' => first_instant(tz, date.at(time.hour(), time.minute(), 0, 0)),
        'h' => first_instant(tz, date.at(time.hour(), 0, 0, 0)),
        'd' => local_midnight(tz, date),
        'w' => {
            let since_monday = i64::from(date.weekday().to_monday_zero_offset());
            date.checked_sub(Span::new().days(since_monday))
                .ok()
                .and_then(|monday| local_midnight(tz, monday))
        }
        'M' => local_midnight(tz, date.first_of_month()),
        'y' => local_midnight(tz, date.first_of_year()),
        _ => None,
    }
    .ok_or_else(|| AuditQueryError::InvalidDateValue {
        value: raw.to_owned(),
    })
}

fn local_midnight(tz: &TimeZoneRules, date: Date) -> Option<Timestamp> {
    first_instant(tz, date.at(0, 0, 0, 0))
}
