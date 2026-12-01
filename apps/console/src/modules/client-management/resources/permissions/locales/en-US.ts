const enUS = {
  permissionsTitle: 'Permissions',
  permissionsNewTitle: 'New permission',
  permissionsNewDescription: 'Add a permission to this resource.',
  permissionsNewAction: 'New permission',
  permissionsDetailTitle: 'Permission details',
  permissionsDetailDescription:
    'Review this permission, its localized display text, and its enabled state.',
  backToPermissions: 'Back to permissions',
  permissionsTableLabel: 'Permissions',
  permissionsColumnPermission: 'Permission',
  permissionsColumnActions: 'Actions',
  permissionsEnabled: 'Enabled',
  permissionsDisabled: 'Disabled',
  permissionsPaginationLabel: 'Permission list pagination',
  permissionsPartialTitle: 'Some permission data could not be loaded',
  permissionsPartialDescription:
    'The page remains usable, but the server returned one or more errors.',
  permissionsEmptyTitle: 'No permissions yet',
  permissionsFilterSearchLabel: 'Search',
  permissionsFilterSearchPlaceholder: 'Permission code',
  permissionsFilterAny: 'Any',
  permissionsFilterStatusLabel: 'Status',
  permissionsResourceUnavailable: 'Resource unavailable',
  permissionsNoReadTitle: 'Permission records cannot be read',
  permissionsNoReadWriteOnlyDescription:
    'You do not have permission to view the permission directory.',
  permissionsCreateNoPermissionTitle: 'You cannot create permissions',
  permissionsCreateNoPermissionDescription:
    'You do not have permission to create permissions.',
  permissionsCreateWriteOnlyTitle:
    'The permission was created but cannot be viewed',
  permissionsCreateWriteOnlyDescription:
    'The permission was created with ID {permissionId}. This account cannot read permission records, so no details are shown.',
  permissionsCreateAnother: 'Create another permission',
  permissionsIdLabel: 'Permission ID',
  permissionsSectionIdentity: 'Permission identity',
  permissionsSectionIdentityDescription:
    'Enter a code unique within this resource.',
  permissionsFieldCode: 'Code',
  permissionsFieldCodeDescription:
    'Unique within this resource. Not translated.',
  permissionsCodeRequired: 'Enter a permission code.',
  permissionsResourceRequired: 'Select an API resource.',
  permissionsMetadataSectionTitle: 'Localized display text',
  permissionsMetadataSectionDescription:
    'Provide a default name. Translations and descriptions are optional.',
  permissionsMetadataNameRequired: 'Enter a default name.',
  permissionsCreateAction: 'Create permission',
  permissionsCreateSuccessToast: 'Permission created',
  permissionsStepUpNote:
    'After authenticating, return to this page and continue. No action was replayed automatically.',
  permissionSettingsTitle: 'Permission settings',
  permissionSettingsSaveAction: 'Save changes',
  permissionSettingsSavedToast: 'Permission updated',
  permissionSettingsSavedTitle: 'Permission settings saved',
  permissionSettingsCommitted: 'Permission changes saved.',
  permissionRefreshFailedTitle:
    'The change was saved but the permission could not be reloaded',
  permissionRefreshFailedDescription:
    'Reload the permission before making another change. Do not repeat the same write.',
  permissionsEnableAction: 'Enable permission',
  permissionsDisableAction: 'Disable permission',
  permissionsEnableTitle: 'Enable this permission?',
  permissionsDisableTitle: 'Disable this permission?',
  permissionsEnableDescription:
    'The permission becomes available for new role assignments and authorization checks.',
  permissionsDisableDescription:
    'This permission stops granting access. Existing role relationships are kept.',
  permissionsEnableConfirm: 'Enable permission',
  permissionsDisableConfirm: 'Disable permission',
  permissionsEnabledToast: 'Permission enabled',
  permissionsDisabledToast: 'Permission disabled',
  permissionsConflictTitle: 'The permission changed while you were working',
  permissionsConflictDescription:
    'Reload the latest version before trying again. The action was not replayed.',
  permissionsRolesTitle: 'Roles using this permission',
  permissionsRolesDescription: 'View the roles that include this permission.',
  permissionsRolesReadRequired:
    'You do not have permission to view related roles.',
  permissionsRolesEmptyTitle: 'No roles use this permission',
} as const

export default enUS
