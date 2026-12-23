import { useMemo } from 'react'

import {
  ConsoleGeneratePseudonymsDocument,
  ConsoleResolvePseudonymDocument,
  type ConsoleGeneratePseudonymsMutation,
  type ConsoleGeneratePseudonymsMutationVariables,
  type ConsoleResolvePseudonymMutation,
  type ConsoleResolvePseudonymMutationVariables,
} from '#/generated/graphql'
import { nextClientMutationId } from '#/lib/graphql/mutation-id'
import { useGraphQLMutation } from '#/lib/graphql/use-graphql-mutation'

export function usePseudonymMutations() {
  const request = useGraphQLMutation()
  return useMemo(
    () => ({
      generate(id: string) {
        return request<
          ConsoleGeneratePseudonymsMutation,
          ConsoleGeneratePseudonymsMutationVariables
        >(ConsoleGeneratePseudonymsDocument, {
          input: { id, clientMutationId: nextClientMutationId() },
        })
      },
      resolve(pseudonym: string) {
        return request<ConsoleResolvePseudonymMutation, ConsoleResolvePseudonymMutationVariables>(
          ConsoleResolvePseudonymDocument,
          { input: { pseudonym, clientMutationId: nextClientMutationId() } },
        )
      },
    }),
    [request],
  )
}
