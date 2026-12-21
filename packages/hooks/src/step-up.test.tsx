import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { afterEach, expect, it, vi } from 'vitest'

import { createStepUp, type StepUpAdapter, type StepUpOutcome } from './step-up'

const { StepUpProvider, useStepUp, useStepUpGate } = createStepUp<string>()

afterEach(cleanup)

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((done) => { resolve = done })
  return { promise, resolve }
}

function adapter(overrides: Partial<StepUpAdapter<string>> = {}): StepUpAdapter<string> {
  return {
    ensure: async () => ({ status: 'ready' }),
    useRequired: () => false,
    useResume: () => ({ requested: false, acknowledge: () => {} }),
    failureMessage: () => 'Request failed',
    ...overrides,
  }
}

function Gate() {
  const [open, setOpen] = useState(0)
  const [resumed, setResumed] = useState(false)
  const gate = useStepUpGate({
    operation: 'edit',
    onReady: (context) => { setOpen((n) => n + 1); setResumed(context.resumed) },
  })
  return (
    <>
      <button type="button" disabled={gate.pending} onClick={() => void gate.run()}>
        Edit{gate.required ? ' (verify)' : ''}
      </button>
      {gate.error ? <p role="alert">{gate.error}</p> : null}
      <output>{open}</output>
      {resumed ? <p>resumed</p> : null}
    </>
  )
}

it('opens only after reauthentication settles with a usable session', async () => {
  const verification = deferred<StepUpOutcome>()
  const ensure = vi.fn(() => verification.promise)
  render(<StepUpProvider adapter={adapter({ ensure })}><Gate /></StepUpProvider>)

  fireEvent.click(screen.getByRole('button', { name: 'Edit' }))
  fireEvent.click(screen.getByRole('button', { name: 'Edit' }))
  expect(ensure).toHaveBeenCalledTimes(1)
  expect(screen.getByRole('button').hasAttribute('disabled')).toBe(true)
  expect(screen.getByRole('status').textContent).toBe('0')

  await act(async () => verification.resolve({ status: 'ready' }))
  expect(screen.getByRole('status').textContent).toBe('1')
  expect(screen.getByRole('button').hasAttribute('disabled')).toBe(false)
})

it('stays closed when reauthentication is cancelled or continues elsewhere', async () => {
  const outcomes: StepUpOutcome[] = [{ status: 'stopped' }, { status: 'pending' }]
  const ensure = vi.fn(async () => outcomes.shift()!)
  render(<StepUpProvider adapter={adapter({ ensure })}><Gate /></StepUpProvider>)

  await act(async () => fireEvent.click(screen.getByRole('button')))
  await act(async () => fireEvent.click(screen.getByRole('button')))
  expect(ensure).toHaveBeenCalledTimes(2)
  expect(screen.getByRole('status').textContent).toBe('0')
  expect(screen.queryByRole('alert')).toBeNull()
})

it('shows a failure beside the trigger and clears it on the next attempt', async () => {
  const ensure = vi.fn<StepUpAdapter<string>['ensure']>()
    .mockRejectedValueOnce(new Error('network'))
    .mockResolvedValueOnce({ status: 'ready' })
  render(<StepUpProvider adapter={adapter({ ensure })}><Gate /></StepUpProvider>)

  await act(async () => fireEvent.click(screen.getByRole('button')))
  expect(screen.getByRole('alert').textContent).toBe('Request failed')

  await act(async () => fireEvent.click(screen.getByRole('button')))
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.getByRole('status').textContent).toBe('1')
})

it('reopens once when the continuation names its key', async () => {
  const acknowledge = vi.fn()
  let requested = true
  const ensure = vi.fn(async () => ({ status: 'ready' }) as const)
  const resuming = adapter({
    ensure,
    resumeKey: (operation) => `${operation}-dialog`,
    useResume: (key) => ({ requested: key === 'edit-dialog' && requested, acknowledge: () => { requested = false; acknowledge() } }),
  })
  render(<StepUpProvider adapter={resuming}><Gate /></StepUpProvider>)

  await act(async () => {})
  expect(acknowledge).toHaveBeenCalledTimes(1)
  expect(ensure).toHaveBeenCalledTimes(1)
  expect(screen.getByRole('status').textContent).toBe('1')
  expect(screen.getByText('resumed')).toBeTruthy()
})

it('ignores a continuation for another trigger', async () => {
  const ensure = vi.fn(async () => ({ status: 'ready' }) as const)
  const resuming = adapter({
    ensure,
    resumeKey: (operation) => `${operation}-dialog`,
    useResume: (key) => ({ requested: key === 'other', acknowledge: () => {} }),
  })
  render(<StepUpProvider adapter={resuming}><Gate /></StepUpProvider>)
  await act(async () => {})
  expect(ensure).not.toHaveBeenCalled()
})

it('runs an imperative gate per operation for transient triggers', async () => {
  const ensure = vi.fn(async (operation: string) =>
    operation === 'delete' ? ({ status: 'ready' }) as const : ({ status: 'stopped' }) as const)
  const opened: string[] = []
  function Menu() {
    const run = useStepUp()
    return (
      <>
        <button type="button" onClick={() => void run('delete', () => opened.push('delete'))}>Delete</button>
        <button type="button" onClick={() => void run('rotate', () => opened.push('rotate'))}>Rotate</button>
      </>
    )
  }
  render(<StepUpProvider adapter={adapter({ ensure })}><Menu /></StepUpProvider>)
  await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Rotate' })))
  await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Delete' })))
  expect(opened).toEqual(['delete'])
})

it('requires a provider', () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  expect(() => render(<Gate />)).toThrow('StepUpProvider is missing')
})

it('uses the fallback adapter outside a provider', async () => {
  const fallback = createStepUp<string>(adapter())
  function Open() {
    const [open, setOpen] = useState(false)
    const gate = fallback.useStepUpGate({ operation: 'edit', onReady: () => setOpen(true) })
    return <button type="button" onClick={() => void gate.run()}>{open ? 'open' : 'closed'}</button>
  }
  render(<Open />)
  await act(async () => fireEvent.click(screen.getByRole('button')))
  expect(screen.getByRole('button').textContent).toBe('open')
})
