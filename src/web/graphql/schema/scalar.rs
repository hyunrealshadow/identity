//! Scalars for points in time and calendar dates.

use async_graphql::{InputValueError, InputValueResult, Scalar, ScalarType, Value};
use jiff::{Timestamp, civil::Date, tz::Offset};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DateTime(pub Timestamp);

/// A point in time.
///
/// The input/output is a string in RFC3339 format.
#[Scalar(name = "DateTime")]
impl ScalarType for DateTime {
    fn parse(value: Value) -> InputValueResult<Self> {
        match &value {
            Value::String(raw) => Ok(Self(raw.parse()?)),
            _ => Err(InputValueError::expected_type(value)),
        }
    }

    fn to_value(&self) -> Value {
        Value::String(self.0.display_with_offset(Offset::UTC).to_string())
    }
}

impl From<Timestamp> for DateTime {
    fn from(value: Timestamp) -> Self {
        Self(value)
    }
}

impl From<DateTime> for Timestamp {
    fn from(value: DateTime) -> Self {
        value.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NaiveDate(pub Date);

/// ISO 8601 calendar date without timezone.
/// Format: %Y-%m-%d
///
/// # Examples
///
/// * `1994-11-13`
/// * `2000-02-24`
#[Scalar(name = "NaiveDate")]
impl ScalarType for NaiveDate {
    fn parse(value: Value) -> InputValueResult<Self> {
        match &value {
            Value::String(raw) => Ok(Self(Date::strptime("%Y-%m-%d", raw)?)),
            _ => Err(InputValueError::expected_type(value)),
        }
    }

    fn to_value(&self) -> Value {
        Value::String(self.0.to_string())
    }
}

impl From<Date> for NaiveDate {
    fn from(value: Date) -> Self {
        Self(value)
    }
}

#[cfg(test)]
mod tests {
    use async_graphql::{ScalarType, Value};

    use super::{DateTime, NaiveDate};

    #[test]
    fn scalars_keep_their_wire_format() {
        let instant = DateTime::parse(Value::from("2026-11-20T18:30:45.5+08:00")).unwrap();
        assert_eq!(
            instant.to_value(),
            Value::from("2026-11-20T10:30:45.5+00:00")
        );
        let date = NaiveDate::parse(Value::from("2026-11-20")).unwrap();
        assert_eq!(date.to_value(), Value::from("2026-11-20"));
        assert!(DateTime::parse(Value::from("2026-11-20")).is_err());
        assert!(NaiveDate::parse(Value::from("2026-11-31")).is_err());
    }
}
