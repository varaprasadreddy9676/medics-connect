import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Alert, Button, Paper, Stack, TextField, Typography } from '@mui/material'
import { ApiError, stateLabel, type Api } from '../api'
import HisCaptureResult from './HisCaptureResult'
import { canonicalId, emptyFields, fields, readCommand, readState, requestFields, storageKey, unresolved, validFields,
  type CaptureState, type Command, type Fields } from './HisCaptureState'

const path = '/api/v2/capture-commands'
const storageIssue = 'Saved capture state is unavailable. Capture actions are locked in this session.'
const refused = ['CAPTURE_AUTHORITY_NOT_VERIFIED', 'CAPTURE_DEADLINE_INVALID', 'CAPTURE_SESSION_EXPIRED']

export default function HisCapture({ api, scope, artifactPreview }: { api: Api; scope: string | null; artifactPreview?: boolean }) {
  const [context, setContext] = useState<Fields>(emptyFields)
  const [lookup, setLookup] = useState('')
  const [state, setState] = useState<CaptureState>({})
  const [storage, setStorage] = useState<string>()
  const [issue, setIssue] = useState('')
  const [busy, setBusy] = useState(false)
  const sending = useRef(false)
  const pendingCancel = useRef<{ id: string; version: number; key: string }>(undefined)
  const { command, pending } = state
  const locked = !storage || busy
  const ongoing = unresolved(command)
  const completedId = !locked && !pending && command?.state === 'COMPLETED' ? command.commandId : undefined

  useEffect(() => {
    let disposed = false
    async function load() {
      if (!scope) throw new Error(storageIssue)
      const key = await storageKey(scope)
      const saved = readState(key)
      if (disposed) return
      setState(saved)
      if (saved.pending) setContext(requestFields(saved.pending.body))
      if (saved.command) setLookup(saved.command.commandId)
      setStorage(key)
    }
    void load().catch(() => { if (!disposed) setIssue(storageIssue) })
    return () => { disposed = true }
  }, [scope])

  function save(next: CaptureState, prior: CaptureState) {
    try {
      if (!storage || JSON.stringify(readState(storage)) !== JSON.stringify(prior))
        throw new Error(storageIssue)
      window.sessionStorage.setItem(storage, JSON.stringify(next))
      setState(next)
      if (next.command) setLookup(next.command.commandId)
    } catch {
      setStorage(undefined)
      throw new Error(storageIssue)
    }
  }

  async function run(task: () => Promise<void>) {
    if (sending.current || !storage) return
    sending.current = true
    setBusy(true)
    setIssue('')
    try {
      await task()
    } catch (error) {
      setIssue(error instanceof ApiError ? error.message : error instanceof Error && error.message === storageIssue
        ? storageIssue : 'The command response is unavailable. Retry the same action to reconcile it.')
    } finally {
      sending.current = false
      setBusy(false)
    }
  }

  function request(event: FormEvent) {
    event.preventDefault()
    if (ongoing || (!pending && !validFields(context))) return
    void run(async () => {
      const draft = pending ?? {
        key: crypto.randomUUID(),
        body: { ...context, contextVersion: Number(context.contextVersion), schemaVersion: '2.0' as const,
          capability: 'REFERENCE_ACQUIRE' as const, requestedDeadlineUtc: new Date(Date.now() + 120000).toISOString() },
      }
      const sendingState = pending ? state : { ...state, pending: draft }
      if (!pending) save(sendingState, state)
      try {
        const created = readCommand(await api<unknown>(path, { body: draft.body, idempotencyKey: draft.key }))
        if (created.state !== 'REQUESTED' || created.version !== 1 || created.deadlineElapsed !== undefined)
          throw new Error('Invalid capture response.')
        save({ command: created }, sendingState)
      } catch (error) {
        if (error instanceof ApiError && error.status === 422 && refused.includes(error.code))
          save({ command }, sendingState)
        throw error
      }
    })
  }

  async function refresh(id: string) {
    const refreshed = readCommand(await api<unknown>(`${path}/${id}`), id)
    if (refreshed.deadlineElapsed === undefined)
      throw new Error('Invalid capture status.')
    if (command?.commandId === id && refreshed.version < command.version)
      throw new Error('Stale capture status.')
    save({ command: refreshed }, state)
  }

  function cancel(current: Command) {
    void run(async () => {
      const prior = pendingCancel.current
      const draft = prior?.id === current.commandId && prior.version === current.version ? prior :
        { id: current.commandId, version: current.version, key: crypto.randomUUID() }
      pendingCancel.current = draft
      try {
        const cancelled = readCommand(await api<unknown>(`${path}/${current.commandId}/cancel`, {
          body: { schemaVersion: '2.0', expectedVersion: draft.version }, idempotencyKey: draft.key,
        }), current.commandId)
        if (cancelled.state !== 'CANCELLED' || cancelled.version !== draft.version + 1)
          throw new Error('Invalid cancellation response.')
        save({ command: cancelled }, state)
        pendingCancel.current = undefined
      } catch (error) {
        if (error instanceof ApiError && error.status === 409) {
          pendingCancel.current = undefined
          await refresh(current.commandId)
        }
        throw error
      }
    })
  }

  return <Stack spacing={2.5}>
    <Alert severity="info">Use the exact synthetic order issuance and its registered acquisition session.</Alert>
    {issue && <Alert severity="error">{issue}</Alert>}
    {pending && <Alert severity="warning">This request may already have reached the server. Retry the exact saved request to recover its status.</Alert>}
    <Paper className="workspace-panel" variant="outlined" component="section" aria-label="Request synthetic capture">
      <Stack spacing={2} component="form" onSubmit={request} sx={{ p: 2 }}>
        <Typography component="h2" variant="h6">Request synthetic capture</Typography>
        {(Object.entries(fields) as [keyof Fields, string][]).map(([field, label]) =>
          <TextField key={field} label={label} required size="small" disabled={locked || Boolean(pending) || ongoing}
            value={context[field]} slotProps={{ htmlInput: { 'aria-label': label, maxLength: 36 } }}
            onChange={event => setContext(current => ({ ...current, [field]: event.target.value }))} />)}
        <Button type="submit" variant="contained" disabled={locked || ongoing || (!pending && !validFields(context))}>
          {pending ? 'Retry exact request' : 'Request capture'}
        </Button>
      </Stack>
    </Paper>
    <Paper className="workspace-panel" variant="outlined" component="section" aria-label="Capture command status">
      <Stack spacing={2} sx={{ p: 2 }}>
        <Typography component="h2" variant="h6">Capture command status</Typography>
        <TextField label="Command ID" size="small" disabled={locked || ongoing || Boolean(pending)}
          value={lookup} onChange={event => setLookup(event.target.value)} />
        <Button variant="outlined" disabled={locked || Boolean(pending) || !canonicalId(lookup)}
          onClick={() => void run(() => refresh(lookup))}>Refresh status</Button>
        {command && <div role="status" aria-label="Latest command state">
          <p><strong>{stateLabel(command.state)}</strong> · Version {command.version}</p>
          <p><code>{command.commandId}</code></p><p>Deadline <time dateTime={command.deadlineUtc}>{command.deadlineUtc}</time></p>
        </div>}
        {command?.state === 'REQUESTED' && command.deadlineElapsed === true && <Alert severity="info">
          The server confirmed that the unaccepted request passed its deadline.
        </Alert>}
        {command?.state === 'REQUESTED' && command.deadlineElapsed !== true && <Button variant="outlined"
          disabled={locked || Boolean(pending)} onClick={() => cancel(command)}>Cancel request</Button>}
      </Stack>
    </Paper>
    <HisCaptureResult key={completedId} api={api} commandId={completedId} artifactPreview={artifactPreview} />
    <Alert severity="info">Receiving-system Save takes place in the receiving workspace.</Alert>
  </Stack>
}
