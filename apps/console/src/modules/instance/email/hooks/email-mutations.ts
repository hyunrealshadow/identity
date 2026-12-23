import { useMemo } from 'react'

import {
  ConsoleEmailSettingsDocument,
  ConsoleInstanceSettingsDocument,
  ConsoleSendTestEmailDocument,
  ConsoleSendTestEmailTemplateDocument,
  ConsoleUpdateEmailDeliverySettingsDocument,
  ConsoleUpdateEmailPolicySettingsDocument,
  ConsoleUpdateEmailTemplateDocument,
  type ConsoleSendTestEmailMutation,
  type ConsoleSendTestEmailMutationVariables,
  type ConsoleSendTestEmailTemplateMutation,
  type ConsoleSendTestEmailTemplateMutationVariables,
  type ConsoleUpdateEmailDeliverySettingsMutation,
  type ConsoleUpdateEmailDeliverySettingsMutationVariables,
  type ConsoleUpdateEmailPolicySettingsMutation,
  type ConsoleUpdateEmailPolicySettingsMutationVariables,
  type ConsoleUpdateEmailTemplateMutation,
  type ConsoleUpdateEmailTemplateMutationVariables,
  type SendTestEmailInput,
  type SendTestEmailTemplateInput,
  type UpdateEmailDeliverySettingsInput,
  type UpdateEmailPolicySettingsInput,
  type UpdateEmailTemplateInput,
} from '#/generated/graphql'
import { nextClientMutationId } from '#/lib/graphql/mutation-id'
import { useGraphQLMutation } from '#/lib/graphql/use-graphql-mutation'

export function useEmailMutations() {
  const request = useGraphQLMutation()
  return useMemo(
    () => ({
      updateDelivery(input: Omit<UpdateEmailDeliverySettingsInput, 'clientMutationId'>) {
        return request<
          ConsoleUpdateEmailDeliverySettingsMutation,
          ConsoleUpdateEmailDeliverySettingsMutationVariables
        >(
          ConsoleUpdateEmailDeliverySettingsDocument,
          { input: { ...input, clientMutationId: nextClientMutationId() } },
          // The authentication settings report whether email can be sent.
          [ConsoleEmailSettingsDocument, ConsoleInstanceSettingsDocument],
        )
      },
      updatePolicy(input: Omit<UpdateEmailPolicySettingsInput, 'clientMutationId'>) {
        return request<
          ConsoleUpdateEmailPolicySettingsMutation,
          ConsoleUpdateEmailPolicySettingsMutationVariables
        >(
          ConsoleUpdateEmailPolicySettingsDocument,
          { input: { ...input, clientMutationId: nextClientMutationId() } },
          [ConsoleEmailSettingsDocument],
        )
      },
      updateTemplate(input: Omit<UpdateEmailTemplateInput, 'clientMutationId'>) {
        return request<
          ConsoleUpdateEmailTemplateMutation,
          ConsoleUpdateEmailTemplateMutationVariables
        >(
          ConsoleUpdateEmailTemplateDocument,
          { input: { ...input, clientMutationId: nextClientMutationId() } },
          [ConsoleEmailSettingsDocument],
        )
      },
      sendTestEmail(input: Omit<SendTestEmailInput, 'clientMutationId'>) {
        return request<ConsoleSendTestEmailMutation, ConsoleSendTestEmailMutationVariables>(
          ConsoleSendTestEmailDocument,
          { input: { ...input, clientMutationId: nextClientMutationId() } },
        )
      },
      sendTestTemplate(input: Omit<SendTestEmailTemplateInput, 'clientMutationId'>) {
        return request<
          ConsoleSendTestEmailTemplateMutation,
          ConsoleSendTestEmailTemplateMutationVariables
        >(ConsoleSendTestEmailTemplateDocument, {
          input: { ...input, clientMutationId: nextClientMutationId() },
        })
      },
    }),
    [request],
  )
}
