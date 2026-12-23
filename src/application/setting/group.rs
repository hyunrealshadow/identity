use std::borrow::Cow;

use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord},
    authorization::{ManagementScope, builtin::deterministic_oid},
};
use serde::Serialize;
use uuid::Uuid;

use super::SettingsSnapshot;
use crate::audit::audit_value_from_serialize;

/// One group of settings an operator edits, written and versioned as a whole.
///
/// Groups are distinct from the storage sections they are bound from. The
/// module that owns the settings implements this for them.
pub trait SettingGroup: Copy + Send + 'static {
    /// What the group holds, as stored.
    type Value: Serialize;

    /// Names the group in versions, audit targets and telemetry, so it must
    /// not change.
    fn name(self) -> Cow<'static, str>;

    fn audit_action(self) -> AuditAction;

    /// The scope that allows changing this group.
    fn write_scope(self) -> ManagementScope;

    fn value(self, snapshot: &SettingsSnapshot) -> Self::Value;

    /// The change as audited. A group holding secrets or long texts must
    /// redact them here.
    fn audit_changes(self, before: &Self::Value, after: &Self::Value) -> AuditChanges {
        let mut changes = AuditChanges::new();
        changes.diff(
            AuditField::Settings,
            &audit_value_from_serialize(before),
            &audit_value_from_serialize(after),
        );
        changes
    }

    /// The optimistic-lock version of this group: a UUID determined by its
    /// stored values, so identical values give the same version and any change
    /// gives another one.
    fn version(self, snapshot: &SettingsSnapshot) -> Uuid {
        let encoded =
            serde_json::to_string(&(self.name(), self.value(snapshot))).unwrap_or_default();
        deterministic_oid(&format!("instance-setting-version:{encoded}"))
    }

    /// Stable audit target identity of this group.
    fn audit_target_oid(self) -> Uuid {
        deterministic_oid(&format!("instance-setting-section:{}", self.name()))
    }

    /// The semantic audit record of a change from `before` to `after`.
    fn audit_record(self, before: &SettingsSnapshot, after: &SettingsSnapshot) -> AuditRecord {
        AuditRecord::success(self.audit_action(), self.audit_target_oid())
            .changes(self.audit_changes(&self.value(before), &self.value(after)))
    }
}
