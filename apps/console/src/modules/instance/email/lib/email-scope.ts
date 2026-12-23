import { fieldAffordance } from '#/lib/graphql/affordances'
import type { EffectivePermissions } from '#/lib/workspace'

/** Visible email actions, derived from the executable field declarations. */
export function emailScope(permissions: EffectivePermissions | null | undefined) {
  return {
    read: fieldAffordance(permissions, 'query', 'emailSettings'),
    deliveryWrite: fieldAffordance(permissions, 'mutation', 'updateEmailDeliverySettings'),
    policyWrite: fieldAffordance(permissions, 'mutation', 'updateEmailPolicySettings'),
    templateWrite: fieldAffordance(permissions, 'mutation', 'updateEmailTemplate'),
    testEmail: fieldAffordance(permissions, 'mutation', 'sendTestEmail'),
    testTemplate: fieldAffordance(permissions, 'mutation', 'sendTestEmailTemplate'),
    preview: fieldAffordance(permissions, 'query', 'emailTemplatePreview'),
  }
}

export type EmailScope = ReturnType<typeof emailScope>
