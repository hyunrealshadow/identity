import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react'

/**
 * What a step-up check decided for one operation.
 *
 * - `ready`: the current authentication satisfies the operation; open it.
 * - `pending`: reauthentication continues outside this call; a resume signal
 *   for the same key reopens the operation once it succeeds.
 * - `stopped`: nothing to open (cancelled, redirected, or a denial the
 *   application already reported).
 * - `failed`: a message the caller shows beside its trigger.
 */
export type StepUpOutcome =
  | { status: 'ready' }
  | { status: 'pending' }
  | { status: 'stopped' }
  | { status: 'failed'; message: string }

export interface StepUpResume {
  /** True while the application asks the operation with this key to reopen. */
  requested: boolean
  /** Consumes the request so it reopens once. */
  acknowledge: () => void
}

/**
 * How one application checks authentication freshness. The hooks own the
 * shared flow; only the adapter knows the transport, the reauthentication
 * window and how a continuation survives it.
 */
export interface StepUpAdapter<Operation> {
  /**
   * Checks the operation and starts reauthentication when it must. It may
   * settle only after reauthentication finishes, re-checking the operation
   * against the new authentication, or report `pending` and resume later.
   * It never replays a mutation the user submitted.
   */
  ensure: (operation: Operation) => Promise<StepUpOutcome>
  /** Advisory: whether the operation currently needs reauthentication. */
  useRequired: (operation: Operation | undefined) => boolean
  /**
   * The dialog an operation reopens after a continuation that leaves the
   * page. Without one, the operation resumes only through `ensure`.
   */
  resumeKey?: (operation: Operation) => string | undefined
  /** The application's continuation signal for a resume key. */
  useResume: (resumeKey: string | undefined) => StepUpResume
  /** Message for an unexpected failure inside `ensure`. */
  failureMessage: () => string
}

/** For adapters whose continuation never leaves the page. */
export const noStepUpResume: StepUpResume = { requested: false, acknowledge: () => {} }

/**
 * Binds the step-up hooks to one application's operation type. Without a
 * provider the hooks use `fallback`, or refuse to run when there is none.
 */
export function createStepUp<Operation>(fallback?: StepUpAdapter<Operation>) {
  const AdapterContext = createContext<StepUpAdapter<Operation> | null>(fallback ?? null)

  function StepUpProvider({
    adapter,
    children,
  }: {
    adapter: StepUpAdapter<Operation>
    children: ReactNode
  }) {
    return <AdapterContext.Provider value={adapter}>{children}</AdapterContext.Provider>
  }

  function useAdapter() {
    const adapter = useContext(AdapterContext)
    if (!adapter) throw new Error('StepUpProvider is missing')
    return adapter
  }

  async function settle(
    adapter: StepUpAdapter<Operation>,
    operation: Operation,
  ): Promise<StepUpOutcome> {
    try {
      return await adapter.ensure(operation)
    } catch {
      return { status: 'failed', message: adapter.failureMessage() }
    }
  }

  /**
   * Imperative gate for triggers that come and go, such as menu items. The
   * calling component must stay mounted while reauthentication runs.
   */
  function useStepUp() {
    const adapter = useAdapter()
    const inFlight = useRef(false)
    return useCallback(
      async (operation: Operation, onReady: () => void): Promise<StepUpOutcome> => {
        if (inFlight.current) return { status: 'stopped' }
        inFlight.current = true
        try {
          const outcome = await settle(adapter, operation)
          if (outcome.status === 'ready') onReady()
          return outcome
        } finally {
          inFlight.current = false
        }
      },
      [adapter],
    )
  }

  /** Whether the operation currently needs reauthentication. */
  function useStepUpRequired(operation: Operation | undefined): boolean {
    return useAdapter().useRequired(operation)
  }

  /**
   * One trigger that opens a dialog or editor for an operation. Running it
   * checks freshness first; after a reauthentication the dialog opens on its
   * own, through the adapter's continuation when the page was left.
   */
  function useStepUpGate({
    operation,
    onReady,
  }: {
    operation: Operation
    /** `resumed` is true when a continuation, not a click, reopened it. */
    onReady: (context: { resumed: boolean }) => void
  }) {
    const adapter = useAdapter()
    const required = adapter.useRequired(operation)
    const resume = adapter.useResume(adapter.resumeKey?.(operation))
    const [pending, setPending] = useState(false)
    const [error, setError] = useState<string>()
    const inFlight = useRef(false)
    const latest = useRef({ operation, onReady })
    latest.current = { operation, onReady }

    const start = useCallback(async (resumed: boolean): Promise<StepUpOutcome> => {
      if (inFlight.current) return { status: 'stopped' }
      inFlight.current = true
      setPending(true)
      setError(undefined)
      try {
        const outcome = await settle(adapter, latest.current.operation)
        if (outcome.status === 'ready') latest.current.onReady({ resumed })
        else if (outcome.status === 'failed') setError(outcome.message)
        return outcome
      } finally {
        inFlight.current = false
        setPending(false)
      }
    }, [adapter])
    const run = useCallback(() => start(false), [start])

    const { requested, acknowledge } = resume
    useEffect(() => {
      if (!requested) return
      acknowledge()
      void start(true)
    }, [requested, acknowledge, start])

    return { run, pending, error, required }
  }

  return { StepUpProvider, useStepUp, useStepUpGate, useStepUpRequired }
}
