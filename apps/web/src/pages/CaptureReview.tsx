import { useRef, useState } from 'react'
import { Alert, Button, CircularProgress, TextField } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { Api } from '../api'
import { ApiError, isId, stateLabel, timestamp } from '../api'

type CaptureContext = { contextId: string; issuanceId: string; version: number; issuer: string }
type Snapshot = { rawId: string; assignmentId: string; generation: string; sequence: string; deviceId: string;
  receiptId: string; payloadSha256: string; profileLockSha256: string; parseState: string; parseCode: string | null;
  candidate: { mode: string; commandId: string | null; sessionId: string; context: CaptureContext; sourceMessageId: string;
    sourceStatus: string; rightLexeme: string; leftLexeme: string; sourceCapturedAtUtc: string | null;
    gatewayReceivedAtUtc: string; cloudReceivedAtUtc: string } | null;
  outcome: { evaluationId: string; disposition: string; reasonCode: string; recordedAtUtc: string;
    currentContext: { identity: CaptureContext; isActive: boolean } | null } | null }
type CapturePage = { items: { rawId: string; parseState: string; parseCode: string | null;
  disposition: string | null; reasonCode: string | null }[]; nextCursor: string | null }
type Decision = { evaluationId: string; approve: boolean; reasonCode: string }
type Write = { id: string; operation: 'evaluate' | 'decision'; key: string; body: Decision | Record<string, never> }

export default function CaptureReview({ api, canApprove }: { api: Api; canApprove: boolean }) {
  const cache = useQueryClient()
  const [input, setInput] = useState('')
  const [selected, setSelected] = useState('')
  const [reason, setReason] = useState('')
  const pending = useRef<Write | null>(null)
  const [cursor, setCursor] = useState<string>()
  const history = useRef<(string | undefined)[]>([])
  const normalized = input.trim().toLowerCase()
  const page = useQuery({
    queryKey: ['capture-review-page', cursor],
    queryFn: ({ signal }) => api<CapturePage>('/api/v2/capture-review-items?limit=25' + (cursor ? `&cursor=${cursor}` : ''), { signal }),
  })
  const lookup = useQuery({
    queryKey: ['capture-review', selected], enabled: Boolean(selected),
    queryFn: ({ signal }) => api<Snapshot>(`/api/v2/capture-review-items/${selected}`, { signal }),
  })
  const save = useMutation({
    mutationFn: ({ id, operation, key, body }: Write) =>
      api<Snapshot>(`/api/v2/capture-review-items/${id}/${operation}`, { body, idempotencyKey: key }),
    onSuccess: snapshot => {
      pending.current = null
      setReason('')
      cache.setQueryData(['capture-review', snapshot.rawId], snapshot)
      void cache.invalidateQueries({ queryKey: ['capture-review-page'] })
    },
    onError: error => {
      if (error instanceof ApiError && error.status < 500 && error.status !== 429) pending.current = null
    },
  })
  const snapshot = lookup.data
  const candidate = snapshot?.candidate
  const outcome = snapshot?.outcome
  const reasonCode = reason.trim().toUpperCase()
  const validReason = /^[A-Z][A-Z0-9_]{0,63}$/.test(reasonCode)
  const terminal = outcome?.disposition === 'ELIGIBLE' || outcome?.disposition === 'REJECTED'
  function submit(operation: Write['operation'], body: Write['body']) {
    if (!snapshot || save.isPending) return
    const existing = pending.current
    const key = existing?.id === snapshot.rawId && existing.operation === operation &&
      JSON.stringify(existing.body) === JSON.stringify(body) ? existing.key : crypto.randomUUID()
    const request = { id: snapshot.rawId, operation, key, body }
    pending.current = request
    save.mutate(request)
  }
  function select(id: string) {
    save.reset()
    setReason('')
    if (selected === id) void lookup.refetch()
    else setSelected(id)
  }

  return <div className="split review-grid">
    <section className="panel section">
      <h2>Capture queue</h2>
      {page.isPending && <div role="status" className="loading"><CircularProgress size={20} /> Loading capture queue</div>}
      {page.error && <Alert severity="error" action={<Button onClick={() => void page.refetch()}>Retry</Button>}>{page.error.message}</Alert>}
      {page.data?.items.length === 0 && <p>No capture evidence recorded.</p>}
      <ul className="selector-list">{page.data?.items.map(item => <li key={item.rawId}>
        <button disabled={save.isPending} type="button" aria-pressed={selected === item.rawId}
          onClick={() => select(item.rawId)}>
          <span><strong>{stateLabel(item.disposition ?? item.parseState)}</strong><small className="opaque">{item.rawId}</small></span>
        </button>
      </li>)}</ul>
      <div className="pagination">
        <Button disabled={history.current.length === 0} onClick={() => setCursor(history.current.pop())}>Previous</Button>
        <Button disabled={!page.data?.nextCursor} onClick={() => {
          if (page.data?.nextCursor) {
            history.current.push(cursor)
            setCursor(page.data.nextCursor)
          }
        }}>Next</Button>
      </div>
    </section>
    <div>
      <form className="search-form" onSubmit={event => {
        event.preventDefault()
        if (!isId(normalized)) return
        select(normalized)
      }}>
        <TextField label="Capture raw ID" size="small" fullWidth value={input} onChange={event => setInput(event.target.value)}
          slotProps={{ htmlInput: { spellCheck: false, maxLength: 80 } }} />
        <Button variant="contained" type="submit" disabled={!isId(normalized) || lookup.isFetching || save.isPending}>Look up</Button>
      </form>
      {selected && lookup.isPending && <div role="status" className="loading"><CircularProgress size={20} /> Loading capture evidence</div>}
      {lookup.error && <Alert severity="error">{lookup.error.message}</Alert>}
      {save.error && <Alert severity="error">{save.error.message}</Alert>}
      {snapshot && <section className="panel section">
        <h2>Original capture evidence</h2>
        <div className="status-heading">
          <span className="pill">{stateLabel(outcome?.disposition ?? snapshot.parseState)}</span>
          <span>{stateLabel(outcome?.reasonCode ?? snapshot.parseCode ?? 'NO_POLICY_EVALUATION')}</span>
        </div>
        <dl className="details">
          <div><dt>Receipt ID</dt><dd className="opaque">{snapshot.receiptId}</dd></div>
          <div><dt>Device ID</dt><dd className="opaque">{snapshot.deviceId}</dd></div>
          <div><dt>Source status</dt><dd>{candidate ? stateLabel(candidate.sourceStatus) : 'Unavailable'}</dd></div>
          <div><dt>Source message ID</dt><dd className="opaque">{candidate?.sourceMessageId ?? 'Unavailable'}</dd></div>
          <div><dt>Original right</dt><dd>{candidate?.rightLexeme ?? 'Unavailable'}</dd></div>
          <div><dt>Original left</dt><dd>{candidate?.leftLexeme ?? 'Unavailable'}</dd></div>
          <div><dt>Acquisition context</dt><dd>{candidate ? `Revision ${candidate.context.version} · ${candidate.context.issuer}` : 'Unavailable'}</dd></div>
          <div><dt>Observed context</dt><dd>{outcome?.currentContext
            ? `Revision ${outcome.currentContext.identity.version} · ${outcome.currentContext.isActive ? 'Active' : 'Inactive'}` : 'Unavailable'}</dd></div>
          <div><dt>Original issuance</dt><dd className="opaque">{candidate?.context.issuanceId ?? 'Unavailable'}</dd></div>
          <div><dt>Device-asserted time</dt><dd>{timestamp(candidate?.sourceCapturedAtUtc)}</dd></div>
          <div><dt>Cloud received</dt><dd>{timestamp(candidate?.cloudReceivedAtUtc)}</dd></div>
          <div><dt>Payload SHA-256</dt><dd className="opaque">{snapshot.payloadSha256}</dd></div>
        </dl>
        <div className="action-row">
          <Button variant="outlined" disabled={terminal || ['PENDING', 'LEASED'].includes(snapshot.parseState) || save.isPending}
            onClick={() => submit('evaluate', {})}>Evaluate policy</Button>
        </div>
        {canApprove && outcome?.disposition === 'REVIEW_REQUIRED' && <>
          <TextField label="Technical decision reason code" fullWidth margin="normal" value={reason}
            disabled={save.isPending} onChange={event => setReason(event.target.value)}
            slotProps={{ htmlInput: { maxLength: 64, spellCheck: false } }} />
          <div className="action-row">
            <Button variant="outlined" color="error" disabled={!validReason || save.isPending}
              onClick={() => submit('decision', { evaluationId: outcome.evaluationId, approve: false, reasonCode })}>Reject</Button>
            <Button variant="contained" disabled={!validReason || save.isPending}
              onClick={() => submit('decision', { evaluationId: outcome.evaluationId, approve: true, reasonCode })}>Approve technically</Button>
          </div>
        </>}
      </section>}
    </div>
  </div>
}
