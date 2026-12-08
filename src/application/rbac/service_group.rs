//! User-group management use cases.
//!
//! Every write requires the exact group permission, re-verifies live authority
//! and the delegation ceiling inside the repository transaction, applies CAS,
//! protects the last recoverable administrator and writes the semantic audit
//! fact before commit. Every write accepts an optional reason annotation

use std::{collections::BTreeSet, sync::Arc};

use identity_domain::{
    authorization::{
        self, GroupOid, GroupValidationError, LocalizedMetadata, LocalizedTextError,
        MAX_GROUP_REASON_LENGTH, RoleOid, validate_group_default, validate_group_descriptions,
        validate_group_names,
    },
    user::UserOid,
};

use super::group::GroupFilter as GroupGroupFilter;
use crate::{
    authorization::ManagementAuthority,
    data_protection::DataProtector,
    error::{
        AppError,
        codes::{authorization as authz_codes, group as group_codes},
    },
    observability::{BusinessEvent, EventSink, EventValue, NoopEventSink, error_outcome},
    pagination::{cursor_kind, paginate},
    rbac::{
        AccountGroupQuery, AddGroupMemberTransaction, CreateGroupTransaction,
        DeleteGroupTransaction, GroupEntityKind, GroupMembershipQuery, GroupQuery, GroupRepository,
        GroupRepositoryError, GroupRoleQuery, GroupStateTransaction, MAX_QUERY_FILTER_LENGTH,
        RemoveGroupMemberTransaction, SetGroupRolesTransaction, UpdateGroupTransaction,
        dedupe_batch_lookups,
        group::{
            AccountGroupPage, AccountGroupPageRequest, AddGroupMemberCommand, CreateGroupCommand,
            DeleteGroupCommand, DeleteGroupResult, Group, GroupFilter,
            GroupMembershipMutationResult, GroupMembershipPage, GroupMembershipPageRequest,
            GroupPage, GroupPageRequest, GroupRoleMutationResult, GroupRolePage,
            GroupRolePageRequest, GroupStateCommand, MAX_GROUP_ROLES, RemoveGroupMemberCommand,
            SetGroupRolesCommand, UpdateGroupCommand,
        },
    },
};

pub struct GroupManagementService {
    repository: Arc<dyn GroupRepository>,
    data_protector: Arc<dyn DataProtector>,
    events: Arc<dyn EventSink>,
}

impl GroupManagementService {
    #[must_use]
    pub fn new(
        repository: Arc<dyn GroupRepository>,
        data_protector: Arc<dyn DataProtector>,
    ) -> Self {
        Self {
            repository,
            data_protector,
            events: Arc::new(NoopEventSink),
        }
    }

    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    // ------------------------------------------------------------------
    // Reads
    // ------------------------------------------------------------------

    #[tracing::instrument(skip_all, name = "rbac.group.find")]
    pub async fn find_group(&self, oid: GroupOid) -> Result<Option<Group>, AppError> {
        self.repository
            .find_group(oid)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.group.find_many")]
    pub async fn find_groups(&self, oids: Vec<GroupOid>) -> Result<Vec<Group>, AppError> {
        let oids = dedupe_batch_lookups(oids, |max| {
            group_codes::error::InvalidCollectionSize::new(max).into()
        })?;
        self.repository
            .find_groups(oids)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.account_groups.count")]
    pub async fn count_account_groups(&self, user_oid: UserOid) -> Result<u64, AppError> {
        self.repository
            .count_account_groups(user_oid)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.account_groups.list")]
    pub async fn list_account_groups(
        &self,
        request: AccountGroupPageRequest,
    ) -> Result<AccountGroupPage, AppError> {
        let order = request.order;
        let user_oid = request.user_oid;
        paginate::<cursor_kind::AccountGroup, _, _, _, _>(
            self.data_protector.as_ref(),
            (order.as_u8(), user_oid.as_uuid()),
            request.page,
            |_, window| async move {
                self.repository
                    .list_account_groups(AccountGroupQuery {
                        user_oid,
                        order,
                        window,
                    })
                    .await
                    .map_err(map_repository_error)
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "rbac.group.count")]
    pub async fn count_groups(&self, filter: GroupGroupFilter) -> Result<u64, AppError> {
        self.repository
            .count_groups(normalize_group_filter(filter)?)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.group.list")]
    pub async fn list_groups(&self, request: GroupPageRequest) -> Result<GroupPage, AppError> {
        let filter = normalize_group_filter(request.filter)?;
        let order = request.order;
        paginate::<cursor_kind::Group, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                filter.query.clone(),
                filter.enabled,
                filter.built_in,
                filter.user_oid.map(|oid| oid.as_uuid()),
                filter.role_oid.map(|oid| oid.as_uuid()),
            ),
            request.page,
            |_, window| {
                let filter = filter.clone();
                async move {
                    self.repository
                        .list_groups(GroupQuery {
                            filter,
                            order,
                            window,
                        })
                        .await
                        .map_err(map_repository_error)
                }
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "rbac.group.memberships.list")]
    pub async fn list_group_memberships(
        &self,
        group_oid: GroupOid,
        request: GroupMembershipPageRequest,
    ) -> Result<GroupMembershipPage, AppError> {
        let order = request.order;
        let filter = request.filter;
        paginate::<cursor_kind::GroupMembership, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                group_oid.as_uuid(),
                filter.enabled,
                filter.user_oid.map(|oid| oid.as_uuid()),
            ),
            request.page,
            |_, window| {
                let filter = filter.clone();
                async move {
                    self.repository
                        .list_group_memberships(GroupMembershipQuery {
                            group_oid,
                            filter,
                            order,
                            window,
                        })
                        .await
                        .map_err(map_repository_error)
                }
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "rbac.group.roles.list")]
    pub async fn list_group_roles(
        &self,
        group_oid: GroupOid,
        request: GroupRolePageRequest,
    ) -> Result<GroupRolePage, AppError> {
        let order = request.order;
        let filter = request.filter;
        paginate::<cursor_kind::GroupRole, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                group_oid.as_uuid(),
                filter.enabled,
                filter.role_oid.map(|oid| oid.as_uuid()),
            ),
            request.page,
            |_, window| {
                let filter = filter.clone();
                async move {
                    self.repository
                        .list_group_roles(GroupRoleQuery {
                            group_oid,
                            filter,
                            order,
                            window,
                        })
                        .await
                        .map_err(map_repository_error)
                }
            },
        )
        .await
    }

    // ------------------------------------------------------------------
    // Writes
    // ------------------------------------------------------------------

    #[tracing::instrument(skip_all, name = "rbac.group.create")]
    pub async fn create_group(
        &self,
        authority: &ManagementAuthority,
        command: CreateGroupCommand,
    ) -> Result<Group, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let metadata = LocalizedMetadata::canonicalize(command.names, command.descriptions)
                .map_err(map_localized_error)?;
            self.repository
                .create_group(CreateGroupTransaction {
                    group_oid: GroupOid::generate(),
                    name: validate_default_text(&command.name, true)?,
                    description: validate_default_text(&command.description, false)?,
                    names: metadata.names,
                    descriptions: metadata.descriptions,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)
        }
        .await;
        self.emit_result("rbac.group.create", &result);
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.group.update")]
    pub async fn update_group(
        &self,
        authority: &ManagementAuthority,
        command: UpdateGroupCommand,
    ) -> Result<Group, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            if command.name.is_none()
                && command.description.is_none()
                && command.names.is_none()
                && command.descriptions.is_none()
            {
                return Err(group_codes::error::EmptyUpdate.into_error());
            }
            if let Some(names) = &command.names {
                validate_group_names(names).map_err(map_validation)?;
            }
            if let Some(descriptions) = &command.descriptions {
                validate_group_descriptions(descriptions).map_err(map_validation)?;
            }
            self.repository
                .update_group(UpdateGroupTransaction {
                    group_oid: command.group_oid,
                    name: command
                        .name
                        .as_deref()
                        .map(|text| validate_default_text(text, true))
                        .transpose()?,
                    description: command
                        .description
                        .as_deref()
                        .map(|text| validate_default_text(text, false))
                        .transpose()?,
                    names: command.names,
                    descriptions: command.descriptions,
                    expected_version: command.expected_version,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)
        }
        .await;
        self.emit_result("rbac.group.update", &result);
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.group.enable")]
    pub async fn enable_group(
        &self,
        authority: &ManagementAuthority,
        command: GroupStateCommand,
    ) -> Result<Group, AppError> {
        self.set_group_enabled(authority, command, true).await
    }

    #[tracing::instrument(skip_all, name = "rbac.group.disable")]
    pub async fn disable_group(
        &self,
        authority: &ManagementAuthority,
        command: GroupStateCommand,
    ) -> Result<Group, AppError> {
        self.set_group_enabled(authority, command, false).await
    }

    async fn set_group_enabled(
        &self,
        authority: &ManagementAuthority,
        command: GroupStateCommand,
        enabled: bool,
    ) -> Result<Group, AppError> {
        let action = if enabled {
            "rbac.group.enable"
        } else {
            "rbac.group.disable"
        };
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            self.repository
                .set_group_enabled(
                    GroupStateTransaction {
                        group_oid: command.group_oid,
                        expected_version: command.expected_version,
                        authority: authority.clone(),
                    },
                    enabled,
                )
                .await
                .map_err(map_repository_error)
        }
        .await;
        self.emit_result(action, &result);
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.group.delete")]
    pub async fn delete_group(
        &self,
        authority: &ManagementAuthority,
        command: DeleteGroupCommand,
    ) -> Result<DeleteGroupResult, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            self.repository
                .delete_group(DeleteGroupTransaction {
                    group_oid: command.group_oid,
                    expected_version: command.expected_version,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)
        }
        .await;
        self.emit_result("rbac.group.delete", &result);
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.group.members.add")]
    pub async fn add_group_member(
        &self,
        authority: &ManagementAuthority,
        command: AddGroupMemberCommand,
    ) -> Result<GroupMembershipMutationResult, AppError> {
        let result = async {
            let reason = validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            self.repository
                .add_group_member(AddGroupMemberTransaction {
                    group_oid: command.group_oid,
                    user_oid: command.user_oid,
                    expected_version: command.expected_version,
                    reason,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)
        }
        .await;
        self.emit_result("rbac.group.members.add", &result);
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.group.members.remove")]
    pub async fn remove_group_member(
        &self,
        authority: &ManagementAuthority,
        command: RemoveGroupMemberCommand,
    ) -> Result<GroupMembershipMutationResult, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            self.repository
                .remove_group_member(RemoveGroupMemberTransaction {
                    group_oid: command.group_oid,
                    user_oid: command.user_oid,
                    expected_version: command.expected_version,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)
        }
        .await;
        self.emit_result("rbac.group.members.remove", &result);
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.group.roles.set")]
    pub async fn set_group_roles(
        &self,
        authority: &ManagementAuthority,
        command: SetGroupRolesCommand,
    ) -> Result<GroupRoleMutationResult, AppError> {
        let result = async {
            let reason = validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            let role_oids = dedupe_limit_roles(command.role_oids)?;
            self.repository
                .set_group_roles(SetGroupRolesTransaction {
                    group_oid: command.group_oid,
                    role_oids,
                    expected_version: command.expected_version,
                    reason,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)
        }
        .await;
        self.emit_result("rbac.group.roles.set", &result);
        result
    }

    fn emit_result<T>(&self, name: &'static str, result: &Result<T, AppError>) {
        let mut event = BusinessEvent::business(name);
        match result {
            Ok(_) => {
                event = event.outcome("success");
            }
            Err(error) => {
                let (outcome, reason) = error_outcome(error);
                event = event
                    .outcome(outcome)
                    .reason(reason)
                    .attribute("error_code", EventValue::Integer(i64::from(error.code())));
            }
        }
        self.events.emit(event);
    }
}

// ----------------------------------------------------------------------
// Validation and error mapping
// ----------------------------------------------------------------------

/// Normalize an optional audit annotation shared by every group management
/// mutation. Blank input becomes an empty reason; only over-long supplied text
/// is rejected.
fn validate_reason(reason: &str) -> Result<String, AppError> {
    authorization::validate_group_reason(reason).map_err(map_validation)
}

fn validate_client_mutation_id(value: Option<&str>) -> Result<(), AppError> {
    crate::authorization::validate_client_mutation_id_with(value, |max| {
        group_codes::error::InvalidClientMutationId::new(max).with_field("client_mutation_id")
    })
}

fn normalize_group_filter(mut filter: GroupFilter) -> Result<GroupFilter, AppError> {
    filter.query = normalize_filter_text(filter.query, "query", MAX_QUERY_FILTER_LENGTH)?;
    Ok(filter)
}

fn normalize_filter_text(
    value: Option<String>,
    field: &'static str,
    max: usize,
) -> Result<Option<String>, AppError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > max {
        return Err(group_codes::error::InvalidFilter::new(field)
            .max(max)
            .with_field(field));
    }
    Ok(Some(value.to_owned()))
}

fn dedupe_limit_roles(role_oids: Vec<RoleOid>) -> Result<Vec<RoleOid>, AppError> {
    if role_oids.len() > MAX_GROUP_ROLES {
        return Err(
            group_codes::error::InvalidCollectionSize::new(MAX_GROUP_ROLES).with_field("role_ids"),
        );
    }
    Ok(role_oids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

fn map_validation(error: GroupValidationError) -> AppError {
    use GroupValidationError as Error;
    match error {
        Error::InvalidName => group_codes::error::InvalidName::new()
            .max(256)
            .with_field("names"),
        Error::InvalidDescription => group_codes::error::InvalidDescription::new()
            .max(1024)
            .with_field("descriptions"),
        Error::InvalidLocale => group_codes::error::InvalidLocale::new()
            .max(35)
            .with_field("names.locale"),
        Error::NameRequired => group_codes::error::NameRequired.with_field("names"),
        Error::DuplicateLocale => group_codes::error::DuplicateLocale::new().with_field("names"),
        Error::TooManyEntries => {
            group_codes::error::InvalidCollectionSize::new(20).with_field("names")
        }
        Error::InvalidReason => {
            group_codes::error::InvalidReason::new(MAX_GROUP_REASON_LENGTH).with_field("reason")
        }
        Error::BuiltInDefinition => group_codes::error::BuiltInProtected::new().into_error(),
    }
}

fn map_localized_error(error: LocalizedTextError) -> AppError {
    use LocalizedTextError as Error;
    match error {
        Error::InvalidLocale { .. } => group_codes::error::InvalidLocale::new()
            .max(35)
            .with_field("names.locale"),
        Error::DuplicateLocale { locale } => group_codes::error::DuplicateLocale::new()
            .locale(locale)
            .with_field("names"),
        Error::EmptyName { .. } => group_codes::error::InvalidName::new().with_field("names"),
        Error::TextTooLong { max, .. } => group_codes::error::InvalidName::new()
            .max(max)
            .with_field("names"),
        Error::TooManyEntries { field, max } => {
            group_codes::error::InvalidCollectionSize::new(max).with_field(field)
        }
    }
}

fn map_repository_error(error: GroupRepositoryError) -> AppError {
    use GroupRepositoryError as Error;
    match error {
        error @ Error::Storage(_) => group_codes::error::StorageFailed.with_source(error),
        Error::Authorization(source) => AppError::from(source),
        error @ Error::AuditFailed(_) => authz_codes::error::AuditWriteFailed.with_source(error),
        Error::LastRecoveryProtected => authz_codes::error::LastOwnerProtected.into_error(),
        Error::CorruptRecord => group_codes::error::StorageFailed.into_error(),
        Error::NotFound(kind) => not_found_error(kind),
        Error::VersionConflict { current_version } => {
            group_codes::error::VersionConflict::new(current_version).with_field("expected_version")
        }
        Error::BuiltInProtected => group_codes::error::BuiltInProtected::new().into_error(),
        Error::GroupDisabled => group_codes::error::Disabled.into_error(),
        Error::RoleDisabled { .. } => group_codes::error::RoleDisabled.with_field("role_ids"),
        Error::DelegationCeilingExceeded { scope } => {
            group_codes::error::DelegationCeilingExceeded::new(scope).with_field("role_ids")
        }
        Error::MembershipAlreadyActive => {
            group_codes::error::MembershipAlreadyActive.with_field("user_id")
        }
        Error::MembershipNotActive => group_codes::error::MembershipNotActive.with_field("user_id"),
        Error::InvalidMetadata { field } => {
            group_codes::error::InvalidMetadata::new(field).into_error()
        }
        Error::EmptyUpdate => group_codes::error::EmptyUpdate.into_error(),
        Error::LimitExceeded { limit } => {
            group_codes::error::InvalidCollectionSize::new(limit).into_error()
        }
    }
}

fn not_found_error(kind: GroupEntityKind) -> AppError {
    match kind {
        GroupEntityKind::Group => group_codes::error::GroupNotFound.into_error(),
        GroupEntityKind::Membership => group_codes::error::MembershipNotFound.into_error(),
        GroupEntityKind::RoleBinding => group_codes::error::RoleBindingNotFound.into_error(),
        GroupEntityKind::User => group_codes::error::UserNotFound.into_error(),
        GroupEntityKind::Role => group_codes::error::RoleNotFound.into_error(),
    }
}

fn validate_default_text(value: &str, name: bool) -> Result<String, AppError> {
    validate_group_default(value, name).map_err(|error| {
        map_validation(error).with_field(if name { "name" } else { "description" })
    })
}
