import { useRef, useState } from 'react'
import { Alert, Button, CircularProgress, TextField } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { Api, DeliveryStatus } from '../api'
import { isId, stateLabel } from '../api'

type Retry = { eventId: string; destinationId: string; reason: string; requestId: string }
const retryable = new Set(['TRANSPORT_ACCEPTED', 'UNCERTAIN', 'DEAD_LETTER'])

export default function Delivery({ api, canRetry }: { api: Api; canRetry: boolean }) {
  const cache = useQueryClient()
  const [input, setInput] = useState('')
  const [id, setId] = useState('')
  const [reason, setReason] = useState('')
  const [destination, setDestination] = useState('')
  const pending = useRef<Retry | null>(null)
  const normalized = input.trim().toLowerCase()
  const status = useQuery({
    queryKey: ['delivery-status', id], enabled: Boolean(id),
    queryFn: ({ signal }) => api<DeliveryStatus>(`/api/v1/deliveries/${id}`, { signal }),
  })
  const retry = useMutation({
    mutationFn: ({ eventId, ...body }: Retry) =>
      api<{ status: 'PENDING' }>(`/api/v1/deliveries/${eventId}/retry`, { body: { schemaVersion: '1.0', ...body } }),
    onSuccess: async (_, request) => {
      pending.current = null
      setReason('')
      setDestination('')
      await cache.invalidateQueries({ queryKey: ['delivery-status', request.eventId] })
    },
  })
  const explanation = reason.trim()
  const validReason = explanation.length > 0 && explanation.length <= 512 && !/[\u0000-\u001f\u007f-\u009f]/u.test(explanation)
  return <div className="delivery-page">
    <form className="search-form" onSubmit={event => {
      event.preventDefault()
      if (!isId(normalized)) return
      setDestination('')
      setReason('')
      retry.reset()
      if (id === normalized) void status.refetch()
      else setId(normalized)
    }}>
      <TextField label="Delivery event ID" size="small" fullWidth value={input}
        onChange={event => setInput(event.target.value)}
        slotProps={{ htmlInput: { spellCheck: false, maxLength: 80 } }} />
      <Button variant="contained" type="submit" disabled={!isId(normalized) || status.isFetching || retry.isPending}>Look up</Button>
    </form>
    {id && status.isPending && <div className="loading" role="status"><CircularProgress size={20} /> Loading delivery</div>}
    {id && status.error && <Alert severity="error">{status.error.message}</Alert>}
    {retry.isSuccess && <Alert severity="success">Retry queued. Check the delivery state for the application receipt.</Alert>}
    {retry.error && <Alert severity="error">{retry.error.message}</Alert>}
    {status.data && <section className="panel section">
      <h2>Destination status</h2>
      <p className="opaque">{status.data.eventId}</p>
      {status.data.deliveries.map(row => <section className="delivery-record" key={row.destinationId}>
        <div className="status-heading"><span className="pill">{stateLabel(row.state)}</span>
          <span>{row.attemptCount} {row.attemptCount === 1 ? 'attempt' : 'attempts'}</span></div>
        <dl className="details">
          <div><dt>Destination ID</dt><dd className="opaque">{row.destinationId}</dd></div>
          <div><dt>Result ID</dt><dd className="opaque">{row.resultId}</dd></div>
          <div><dt>Result revision</dt><dd>{row.revision}</dd></div>
          {row.lastError && <div><dt>Last error code</dt><dd>{row.lastError}</dd></div>}
        </dl>
        {canRetry && retryable.has(row.state) && (destination === row.destinationId
          ? <form onSubmit={event => {
            event.preventDefault()
            if (!validReason || retry.isPending) return
            const prior = pending.current
            const requestId = prior?.eventId === id && prior.destinationId === row.destinationId && prior.reason === explanation
              ? prior.requestId : crypto.randomUUID()
            const request = { eventId: id, destinationId: row.destinationId, reason: explanation, requestId }
            pending.current = request
            retry.mutate(request)
          }}>
            <TextField label="Retry reason" fullWidth value={reason} onChange={event => setReason(event.target.value)}
              slotProps={{ htmlInput: { maxLength: 512 } }} disabled={retry.isPending} />
            <div className="action-row">
              <Button disabled={retry.isPending} onClick={() => setDestination('')}>Cancel</Button>
              <Button variant="contained" type="submit" disabled={!validReason || retry.isPending}>Queue retry</Button>
            </div>
          </form>
          : <Button disabled={retry.isPending} onClick={() => { setDestination(row.destinationId); setReason(''); retry.reset() }}>Request retry</Button>)}
      </section>)}
    </section>}
  </div>
}
