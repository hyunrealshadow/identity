//! How `timestamptz` and `date` columns map to the application's time types.

use jiff::{Timestamp, civil::Date};
use sea_orm::{
    ColIdx, QueryResult, TryGetError, TryGetable,
    sea_query::{ArrayType, ColumnType, Nullable, Value, ValueType, ValueTypeErr},
};
use time::OffsetDateTime;

/// The value columns that cannot be null store for "never",
/// `9999-12-31T23:59:59Z`. It lies past [`Timestamp::MAX`], which stands for it.
const NEVER_UNIX_SECONDS: i64 = 253_402_300_799;

/// A `timestamptz` column value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DbTimestamp(Timestamp);

impl DbTimestamp {
    /// The stored value for "never".
    pub const NEVER: Self = Self(Timestamp::MAX);

    #[must_use]
    pub const fn instant(self) -> Timestamp {
        self.0
    }

    fn to_column(self) -> OffsetDateTime {
        if self == Self::NEVER {
            return OffsetDateTime::from_unix_timestamp(NEVER_UNIX_SECONDS)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH);
        }
        OffsetDateTime::from_unix_timestamp_nanos(self.0.as_nanosecond())
            .unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }

    fn from_column(value: OffsetDateTime) -> Self {
        let limit = if value.unix_timestamp() < 0 {
            Timestamp::MIN
        } else {
            Timestamp::MAX
        };
        Self(Timestamp::from_nanosecond(value.unix_timestamp_nanos()).unwrap_or(limit))
    }
}

/// The Unix epoch, for rows built outside the database.
impl Default for DbTimestamp {
    fn default() -> Self {
        Self(Timestamp::UNIX_EPOCH)
    }
}

/// Convert an instant for a column or a query parameter.
pub trait ToDb {
    fn to_db(self) -> DbTimestamp;
}

impl ToDb for Timestamp {
    fn to_db(self) -> DbTimestamp {
        DbTimestamp(self)
    }
}

impl From<Timestamp> for DbTimestamp {
    fn from(value: Timestamp) -> Self {
        Self(value)
    }
}

impl From<DbTimestamp> for Timestamp {
    fn from(value: DbTimestamp) -> Self {
        value.0
    }
}

impl From<DbTimestamp> for Value {
    fn from(value: DbTimestamp) -> Self {
        value.to_column().into()
    }
}

impl TryGetable for DbTimestamp {
    fn try_get_by<I: ColIdx>(row: &QueryResult, index: I) -> Result<Self, TryGetError> {
        OffsetDateTime::try_get_by(row, index).map(Self::from_column)
    }
}

impl ValueType for DbTimestamp {
    fn try_from(value: Value) -> Result<Self, ValueTypeErr> {
        <OffsetDateTime as ValueType>::try_from(value).map(Self::from_column)
    }

    fn type_name() -> String {
        "DbTimestamp".to_owned()
    }

    fn array_type() -> ArrayType {
        <OffsetDateTime as ValueType>::array_type()
    }

    fn column_type() -> ColumnType {
        <OffsetDateTime as ValueType>::column_type()
    }
}

impl Nullable for DbTimestamp {
    fn null() -> Value {
        <OffsetDateTime as Nullable>::null()
    }
}

/// A `date` column value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbDate(pub Date);

impl TryGetable for DbDate {
    fn try_get_by<I: ColIdx>(row: &QueryResult, index: I) -> Result<Self, TryGetError> {
        let value = time::Date::try_get_by(row, index)?;
        let invalid = |message: String| TryGetError::DbErr(sea_orm::DbErr::Type(message));
        let year: i16 =
            TryInto::<i16>::try_into(value.year()).map_err(|error| invalid(error.to_string()))?;
        let month = u8::from(value.month()).cast_signed();
        Date::new(year, month, value.day().cast_signed())
            .map(Self)
            .map_err(|error| invalid(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::sea_query::{Value, ValueType};

    use super::{DbTimestamp, NEVER_UNIX_SECONDS, ToDb};
    use jiff::Timestamp;

    #[test]
    fn instants_survive_a_round_trip() {
        for raw in [
            "1969-12-31T23:59:59.999999Z",
            "2026-11-20T10:30:45.123456Z",
            "9999-12-30T21:59:59Z",
        ] {
            let instant: Timestamp = raw.parse().unwrap();
            let value = Value::from(instant.to_db());
            assert_eq!(<DbTimestamp as ValueType>::unwrap(value).instant(), instant);
        }
    }

    #[test]
    fn never_keeps_its_stored_value() {
        let stored = time::OffsetDateTime::from_unix_timestamp(NEVER_UNIX_SECONDS).unwrap();
        assert_eq!((stored.year(), stored.day(), stored.hour()), (9999, 31, 23));
        assert_eq!(Value::from(DbTimestamp::NEVER), Value::from(stored));
        assert_eq!(
            <DbTimestamp as ValueType>::unwrap(Value::from(stored)),
            DbTimestamp::NEVER
        );
    }
}
