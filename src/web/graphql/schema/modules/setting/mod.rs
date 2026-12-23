//! Instance settings: read-only deployment facts plus the editable protocol,
//! authentication and session sections, each versioned and written as one unit.

mod mutation;
mod query;
pub(crate) mod types;

pub(crate) use mutation::SettingMutation;
pub(crate) use query::SettingQuery;
