import { useRef, useState } from 'react'
import { Alert, Button, CircularProgress, TextField } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { Api, ReviewDetail, ReviewPage } from '../api'
import { stateLabel, timestamp } from '../api'

type Decision = { reviewId: string; kind: 'approve' | 'reject'; key: string;
  body: { schemaVersion: '1.0'; expectedVersion: number; reason: string; contextId?: string; contextVersion?: number } }

export default function Review({ api, canApprove }: { api: Api; canApprove: boolean }) {
  const cache = useQueryClient()
  const [cursor, setCursor] = useState<string>()
  const history = useRef<(string | undefined)[]>([])
  const [selected, setSelected] = useState<string>()
  const [reason, setReason] = useState('')
  const pending = useRef<Decision | null>(null)
  const list = useQuery({
    queryKey: ['review-items', cursor],
    queryFn: ({ signal }) => api<ReviewPage>('/api/v1/review-items?limit=25' + (cursor ? `&cursor=${cursor}` : ''), { signal }),
  })
  const detail = useQuery({
    queryKey: ['review-detail', selected], enabled: Boolean(selected),
    queryFn: ({ signal }) => api<ReviewDetail>(`/api/v1/review-items/${selected}`, { signal }),
  })
  const decision = useMutation({
    mutationFn: ({ reviewId, kind, key, body }: Decision) =>
      api<unknown>(`/api/v1/review-items/${reviewId}/${kind}`, { body, idempotencyKey: key }),
    onSuccess: async (_, action) => {
      pending.current = null
      setReason('')
      await Promise.all([
        cache.invalidateQueries({ queryKey: ['review-items'] }),
        cache.invalidateQueries({ queryKey: ['review-detail', action.reviewId] }),
      ])
    },
  })
  const item = detail.data
  const explanation = reason.trim()
  const validReason = explanation.length > 0 && explanation.length <= 512 && !/[\u0000-\u001f\u007f-\u009f]/u.test(explanation)
  const select = (id: string) => {
    setSelected(id)
    setReason('')
    decision.reset()
  }
  const submit = (kind: Decision['kind']) => {
    if (!item || !validReason) return
    const base = { schemaVersion: '1.0' as const, expectedVersion: item.expectedVersion, reason: explanation }
    const body = kind === 'approve' && item.context ? {
      ...base, contextId: item.context.id, contextVersion: item.context.version,
    } : base
    const prior = pending.current
    const key = prior?.reviewId === item.reviewId && prior.kind === kind && JSON.stringify(prior.body) === JSON.stringify(body)
      ? prior.key : crypto.randomUUID()
    const action = { reviewId: item.reviewId, kind, body, key }
    pending.current = action
    decision.mutate(action)
  }
  return <div className="split review-grid">
    <section className="panel section">
      <h2>Review items</h2>
      {list.isPending && <div className="loading" role="status"><CircularProgress size={20} /> Loading review items</div>}
      {list.error && <Alert severity="error" action={<Button onClick={() => void list.refetch()}>Retry</Button>}>{list.error.message}</Alert>}
      {list.data?.items.length === 0 && <p>No acquisitions to review.</p>}
      <ul className="selector-list">
        {list.data?.items.map(row => <li key={row.reviewId}><button type="button" disabled={decision.isPending}
          aria-pressed={selected === row.reviewId} onClick={() => select(row.reviewId)}>
          <span><strong>{stateLabel(row.state)}</strong><small className="opaque">{row.reviewId}</small></span>
        </button></li>)}
      </ul>
      <div className="pagination">
        <Button disabled={history.current.length === 0} onClick={() => setCursor(history.current.pop())}>Previous</Button>
        <Button disabled={!list.data?.nextCursor} onClick={() => {
          if (list.data?.nextCursor) {
            history.current.push(cursor)
            setCursor(list.data.nextCursor)
          }
        }}>Next</Button>
      </div>
    </section>
    <section className="panel section" aria-label="Review evidence">
      <h2>Acquisition evidence</h2>
      {!selected && <p>Select a review item to see evidence and context.</p>}
      {selected && detail.isPending && <div className="loading" role="status"><CircularProgress size={20} /> Loading evidence</div>}
      {detail.error && <Alert severity="error" action={<Button onClick={() => void detail.refetch()}>Retry</Button>}>{detail.error.message}</Alert>}
      {item && <>
        <div className="status-heading"><span className="pill">{stateLabel(item.state)}</span>{item.reason && <span>{stateLabel(item.reason)}</span>}</div>
        <dl className="details">
          <div><dt>Source identifier</dt><dd>{item.evidence.sourceIdentifier ?? 'Unavailable'}</dd></div>
          <div><dt>Issuer</dt><dd>{item.evidence.issuer ?? 'Unavailable'}</dd></div>
          <div><dt>Source status</dt><dd>{item.evidence.sourceStatus ?? 'Unavailable'}</dd></div>
          <div><dt>Context revision</dt><dd>{item.context ? `${item.context.version} · ${stateLabel(item.context.state)}` : 'Unavailable'}</dd></div>
          <div><dt>Right</dt><dd>{item.evidence.right ?? 'Unavailable'}</dd></div>
          <div><dt>Left</dt><dd>{item.evidence.left ?? 'Unavailable'}</dd></div>
          <div><dt>Gateway received</dt><dd>{timestamp(item.evidence.receivedAtUtc)}</dd></div>
          <div><dt>Cloud received</dt><dd>{timestamp(item.evidence.cloudReceivedAtUtc)}</dd></div>
          <div><dt>Receipt ID</dt><dd className="opaque">{item.evidence.receiptId}</dd></div>
          <div><dt>Payload SHA-256</dt><dd className="opaque">{item.evidence.payloadSha256}</dd></div>
        </dl>
        {canApprove && item.expectedVersion > 0 && !['ELIGIBLE', 'REJECTED'].includes(item.state) && <>
          <TextField label="Decision reason" value={reason} onChange={event => setReason(event.target.value)}
            slotProps={{ htmlInput: { maxLength: 512 } }} fullWidth disabled={decision.isPending} />
          <div className="action-row">
            <Button variant="outlined" color="error" disabled={!validReason || decision.isPending}
              onClick={() => submit('reject')}>Reject</Button>
            <Button variant="contained" disabled={!validReason || decision.isPending ||
              item.context?.state !== 'ACTIVE' || item.reason !== 'AWAITING_REVIEW'}
              onClick={() => submit('approve')}>Approve technically</Button>
          </div>
        </>}
        {decision.error && <Alert severity="error">{decision.error.message}</Alert>}
        {decision.isSuccess && <Alert severity="success">Technical decision recorded.</Alert>}
      </>}
    </section>
  </div>
}
