//! IANA time-zone value used by profile preferences and zoned aggregates.
//!
//! The wrapper accepts only names known to the bundled IANA database. It does
//! not accept numeric UTC offsets or free-form labels, because those cannot
//! describe daylight-saving transitions for historical and future dates.

use std::fmt;

use jiff::{Timestamp, civil, tz};
use thiserror::Error;

/// Rejected time-zone input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TimeZoneError {
    /// The caller supplied an empty or whitespace-only value.
    #[error("time zone is empty")]
    Empty,

    /// The caller supplied a value that is not an IANA identifier.
    #[error("time zone is not a valid IANA identifier")]
    Invalid,
}

/// A validated IANA time zone, named as in the bundled database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TimeZone(&'static str);

impl TimeZone {
    /// Parse a trimmed IANA identifier. Parsing is case-insensitive; aliases
    /// keep the name under which the database lists them.
    pub fn parse(value: &str) -> Result<Self, TimeZoneError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(TimeZoneError::Empty);
        }
        jiff_tzdb::get(value)
            .map(|(name, _)| Self(name))
            .ok_or(TimeZoneError::Invalid)
    }

    /// UTC, used when no preference or explicit dashboard zone is supplied.
    #[must_use]
    pub const fn utc() -> Self {
        Self("UTC")
    }

    /// The rules of this zone.
    #[must_use]
    pub fn rules(self) -> tz::TimeZone {
        jiff_tzdb::get(self.0)
            .and_then(|(name, data)| tz::TimeZone::tzif(name, data).ok())
            .unwrap_or(tz::TimeZone::UTC)
    }

    /// The canonical IANA name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }

    /// Normalize a present profile value. An empty or whitespace-only string
    /// clears the preference, and a valid identifier becomes its canonical IANA
    /// name.
    pub fn profile_patch_value(value: &str) -> Result<Option<String>, TimeZoneError> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(None);
        }
        Self::parse(value).map(|zone| Some(zone.name().to_owned()))
    }
}

/// The first real instant at or after the local time `at`: the earlier
/// occurrence of a repeated time, and the end of the gap a skipped one falls in.
/// `None` when it is outside the representable range.
#[must_use]
pub fn first_instant(zone: &tz::TimeZone, at: civil::DateTime) -> Option<Timestamp> {
    match zone.to_ambiguous_timestamp(at).offset() {
        tz::AmbiguousOffset::Unambiguous { offset }
        | tz::AmbiguousOffset::Fold { before: offset, .. } => offset.to_timestamp(at).ok(),
        tz::AmbiguousOffset::Gap { after, .. } => {
            // Read with the offset after the gap, the skipped time is an
            // instant before the transition that ends it.
            let before = after.to_timestamp(at).ok()?;
            zone.following(before).next().map(|next| next.timestamp())
        }
    }
}

impl Default for TimeZone {
    fn default() -> Self {
        Self::utc()
    }
}

impl fmt::Display for TimeZone {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::{TimeZone, TimeZoneError, first_instant};

    #[test]
    fn every_bundled_zone_has_rules() {
        for name in jiff_tzdb::available() {
            let zone = TimeZone::parse(name).unwrap();
            assert_eq!(zone.rules().iana_name(), Some(zone.name()), "{name}");
        }
    }

    #[test]
    fn local_times_resolve_to_the_first_real_instant() {
        for (zone, at, expected) in [
            // Skipped hour, repeated hour, skipped midnight, skipped day.
            (
                "America/New_York",
                date(2026, 3, 8).at(2, 30, 0, 0),
                "2026-03-08T07:00:00Z",
            ),
            (
                "America/New_York",
                date(2026, 11, 1).at(1, 30, 0, 0),
                "2026-11-01T05:30:00Z",
            ),
            (
                "America/Sao_Paulo",
                date(2018, 11, 4).at(0, 0, 0, 0),
                "2018-11-04T03:00:00Z",
            ),
            (
                "Pacific/Apia",
                date(2011, 12, 30).at(0, 0, 0, 0),
                "2011-12-30T10:00:00Z",
            ),
            (
                "Asia/Tokyo",
                date(2026, 11, 20).at(0, 0, 0, 0),
                "2026-11-19T15:00:00Z",
            ),
        ] {
            let rules = TimeZone::parse(zone).unwrap().rules();
            assert_eq!(
                first_instant(&rules, at).unwrap().to_string(),
                expected,
                "{zone}"
            );
        }
    }

    #[test]
    fn parses_valid_iana_identifiers() {
        let zone = TimeZone::parse("Europe/Paris").unwrap();
        assert_eq!(zone.name(), "Europe/Paris");
    }

    #[test]
    fn trims_whitespace_and_accepts_case_insensitive_names() {
        let zone = TimeZone::parse("  asia/tokyo \t").unwrap();
        assert_eq!(zone.name(), "Asia/Tokyo");
        assert_eq!(TimeZone::parse("utc").unwrap(), TimeZone::utc());
    }

    #[test]
    fn rejects_empty_offsets_and_garbage() {
        assert_eq!(TimeZone::parse("   "), Err(TimeZoneError::Empty));
        assert_eq!(TimeZone::parse(""), Err(TimeZoneError::Empty));
        assert_eq!(TimeZone::parse("+02:00"), Err(TimeZoneError::Invalid));
        assert_eq!(TimeZone::parse("UTC+2"), Err(TimeZoneError::Invalid));
        assert_eq!(
            TimeZone::parse("Not/A_Real_Zone"),
            Err(TimeZoneError::Invalid)
        );
    }

    #[test]
    fn profile_patch_normalizes_without_persisting_empty_strings() {
        assert_eq!(
            TimeZone::profile_patch_value(" Europe/Paris ").unwrap(),
            Some("Europe/Paris".to_owned())
        );
        assert_eq!(TimeZone::profile_patch_value("").unwrap(), None);
        assert_eq!(TimeZone::profile_patch_value("  \t").unwrap(), None);
        assert_eq!(
            TimeZone::profile_patch_value("-07:00"),
            Err(TimeZoneError::Invalid)
        );
    }
}
