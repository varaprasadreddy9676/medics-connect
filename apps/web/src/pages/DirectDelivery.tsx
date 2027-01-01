import { useState } from 'react'
import { Alert, Button, CircularProgress, TextField } from '@mui/material'
import { skipToken, useQuery } from '@tanstack/react-query'
import type { Api } from '../api'
import { isId, stateLabel, timestamp } from '../api'

type Receipt = {
  applicationReceiptId: string
  cloudAcceptanceId: string
  evidenceSha256: string
  recordedAtUtc: string
  outcome: string
  rejectionCode: string | null
}
type Status = {
  routeId: string
  eventId: string
  delivery: {
    destinationId: string
    state: string
    attemptCount: number
    lastError: string | null
    resultId: string
    revision: number
    representationSha256: string
    applicationReceipt: Receipt | null
  }
}

export default function DirectDelivery({ api }: { api: Api }) {
  const [routeInput, setRouteInput] = useState('')
  const [eventInput, setEventInput] = useState('')
  const [selection, setSelection] = useState<{ route: string; event: string }>()
  const route = routeInput.trim().toLowerCase()
  const event = eventInput.trim().toLowerCase()
  const valid = isId(route) && isId(event)
  const status = useQuery({
    queryKey: ['direct-delivery-status', selection],
    queryFn: selection ? ({ signal }) => api<Status>(
      `/api/v2/direct-capture/routes/${selection.route}/events/${selection.event}`, { signal }) : skipToken,
  })
  const data = status.data
  const delivery = data?.delivery
  const receipt = delivery?.applicationReceipt

  return <div className="delivery-page">
    <form className="search-form" onSubmit={submit => {
      submit.preventDefault()
      if (!valid) return
      if (selection?.route === route && selection.event === event) void status.refetch()
      else setSelection({ route, event })
    }}>
      <TextField label="Direct route ID" size="small" fullWidth value={routeInput}
        onChange={change => setRouteInput(change.target.value)}
        slotProps={{ htmlInput: { spellCheck: false, maxLength: 36 } }} />
      <TextField label="Delivery event ID" size="small" fullWidth value={eventInput}
        onChange={change => setEventInput(change.target.value)}
        slotProps={{ htmlInput: { spellCheck: false, maxLength: 36 } }} />
      <Button variant="contained" type="submit" disabled={!valid || status.isFetching}>Look up</Button>
    </form>
    {status.isFetching && <div className="loading" role="status"><CircularProgress size={20} /> Checking delivery</div>}
    {status.error && <Alert severity="error">{status.error.message}</Alert>}
    {data && delivery && !status.error && <section className="panel section">
      <h2>Delivery evidence</h2>
      <span className="pill">{stateLabel(delivery.state)}</span>
      {delivery.state === 'UNCERTAIN' && <p>Reconcile the receiving application before any retry.</p>}
      <dl className="details">
        <div><dt>Event ID</dt><dd className="opaque">{data.eventId}</dd></div>
        <div><dt>Destination ID</dt><dd className="opaque">{delivery.destinationId}</dd></div>
        <div><dt>Result ID</dt><dd className="opaque">{delivery.resultId}</dd></div>
        <div><dt>Revision</dt><dd>{delivery.revision}</dd></div>
        <div><dt>Representation SHA-256</dt><dd className="opaque">{delivery.representationSha256}</dd></div>
        <div><dt>Transport attempts</dt><dd>{delivery.attemptCount}</dd></div>
        {delivery.lastError && <div><dt>Last error code</dt><dd>{delivery.lastError}</dd></div>}
        {receipt ? <>
          <div><dt>Application receipt ID</dt><dd className="opaque">{receipt.applicationReceiptId}</dd></div>
          <div><dt>Cloud acceptance ID</dt><dd className="opaque">{receipt.cloudAcceptanceId}</dd></div>
          <div><dt>Receipt SHA-256</dt><dd className="opaque">{receipt.evidenceSha256}</dd></div>
          {receipt.rejectionCode && <div><dt>Application rejection code</dt><dd>{stateLabel(receipt.rejectionCode)}</dd></div>}
          <div><dt>Cloud receipt recorded</dt><dd>{timestamp(receipt.recordedAtUtc)}</dd></div>
        </> : <div><dt>Application receipt</dt><dd>No application outcome recorded</dd></div>}
      </dl>
    </section>}
  </div>
}
