import {
  createContext,
  useCallback,
  useContext,
  useRef,
  useState,
  type ReactNode,
} from 'react'

const SettingsDraftsContext = createContext<Map<string, unknown> | null>(null)

/**
 * Holds unsaved edits by section and version; see {@link useSettingsDraft}.
 *
 * Kept here rather than in each form: replacing the session (for example
 * after reauthentication) empties the read cache, which unmounts the forms
 * until the settings are read again with the new session.
 */
export function SettingsDraftsProvider({ children }: { children: ReactNode }) {
  const drafts = useRef(new Map<string, unknown>()).current
  return (
    <SettingsDraftsContext.Provider value={drafts}>{children}</SettingsDraftsContext.Provider>
  )
}

/**
 * Form state for one version of one settings section that survives the form
 * being unmounted while the settings are read again. A draft is restored only
 * for the version it was made against; once the section changes, the form
 * starts from the stored values. `reset` forgets the draft after a save or a
 * discard.
 */
export function useSettingsDraft<T>(
  section: string,
  version: string,
  initial: () => T,
): readonly [T, (next: T | ((current: T) => T)) => void, () => void] {
  const drafts = useContext(SettingsDraftsContext)
  if (!drafts) throw new Error('Settings drafts context is missing')
  const key = `${section}\0${version}`
  const [draft, setDraft] = useState<T>(() =>
    drafts.has(key) ? (drafts.get(key) as T) : initial(),
  )
  const update = useCallback(
    (next: T | ((current: T) => T)) => {
      setDraft((current) => {
        const value =
          typeof next === 'function' ? (next as (current: T) => T)(current) : next
        for (const stored of drafts.keys()) {
          if (stored.startsWith(`${section}\0`) && stored !== key) drafts.delete(stored)
        }
        drafts.set(key, value)
        return value
      })
    },
    [drafts, key, section],
  )
  const reset = useCallback(() => {
    drafts.delete(key)
    setDraft(initial())
    // `initial` reads the stored values of this version.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [drafts, key])
  return [draft, update, reset] as const
}
