import { useMemo } from 'react'

import {
  ConsoleGeneratePseudonymsDocument,
  type ConsoleGeneratePseudonymsMutation,
  type ConsoleGeneratePseudonymsMutationVariables,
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
    }),
    [request],
  )
}
