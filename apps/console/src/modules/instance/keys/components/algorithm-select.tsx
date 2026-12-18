import { Field, FieldLabel } from '@unrealshadow/ui-kit/components/field'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@unrealshadow/ui-kit/components/select'
import { useId } from 'react'

import type { ConsoleSigningKeyAlgorithmsQuery } from '#/generated/graphql'

export type SigningKeyOption = ConsoleSigningKeyAlgorithmsQuery['signingKeyAlgorithms'][number]

/** One option: an algorithm with one key it signs with (EdDSA has two). */
export function optionId(option: Pick<SigningKeyOption, 'algorithm' | 'keyAlgorithm'>): string {
  return `${option.algorithm}:${option.keyAlgorithm}`
}

export function formatSigningAlgorithm(algorithm: string): string {
  return algorithm.replace(/_/g, '-')
}

export interface AlgorithmOption {
  id: string
  name: string
  /** What tells options with similar names apart. */
  detail: string
}

function AlgorithmText({ option }: { option: AlgorithmOption }) {
  return (
    <span className="flex min-w-0 items-baseline gap-2">
      <span className="shrink-0 font-medium">{option.name}</span>
      {option.detail && option.detail !== option.name ? (
        <span className="truncate text-xs text-muted-foreground">{option.detail}</span>
      ) : null}
    </span>
  )
}

/** An algorithm or key type, with its detail after it. */
export function AlgorithmSelect({
  label,
  placeholder,
  value,
  onChange,
  options,
  isDisabled = false,
}: {
  label: string
  /** Shown until an option is chosen; nothing is chosen for the user. */
  placeholder: string
  /** The chosen option's id, or null while none is chosen. */
  value: string | null
  onChange: (id: string) => void
  options: readonly AlgorithmOption[]
  isDisabled?: boolean
}) {
  const id = useId()
  const byId = new Map(options.map((option) => [option.id, option]))
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Select
        value={value}
        onValueChange={(next: string | null) => {
          if (next && byId.has(next)) onChange(next)
        }}
        items={options.map((option) => ({
          value: option.id,
          label: `${option.name} ${option.detail}`,
        }))}
        disabled={isDisabled}
      >
        <SelectTrigger id={id} className="w-full">
          <SelectValue>
            {(selected: string | null) => {
              const option = selected ? byId.get(selected) : undefined
              return option ? <AlgorithmText option={option} /> : placeholder
            }}
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          {options.map((option) => (
            <SelectItem key={option.id} value={option.id}>
              <AlgorithmText option={option} />
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </Field>
  )
}
