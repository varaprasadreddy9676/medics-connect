import { useRef, useState } from 'react'
import { Alert, Button, CircularProgress, TextField } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import type { Api } from '../api'
import { isId, stateLabel, timestamp } from '../api'

type RouteEvent = { cursor: string; eventId: string; resultId: string; revision: number; publishedAtUtc: string;
  handoffState: string; grantState: string; applicationState: string;
  handoff: { handoffId: string; relayId: string; grantEpoch: string; recordedAtUtc: string } | null;
  application: { applicationReceiptId: string; cloudAcceptanceId: string; observedAtUtc: string; recordedAtUtc: string } | null }
type Report = { routeId: string; destinationId: string; enabled: boolean; currentGrant: { relayId: string; grantEpoch: string } | null;
  authorization?: { state: string; startsAtUtc: string | null; expiresAtUtc: string | null }
  events: RouteEvent[]; nextCursor: string | null }

export default function RelayStatus({ api }: { api: Api }) {
  const [input, setInput] = useState('')
  const [route, setRoute] = useState('')
  const [after, setAfter] = useState<string>()
  const history = useRef<(string | undefined)[]>([])
  const id = input.trim().toLowerCase()
  const report = useQuery({
    queryKey: ['relay-event-status', route, after], enabled: Boolean(route),
    queryFn: ({ signal }) => api<Report>(`/api/v2/relay/routes/${route}/events?limit=20${after ? `&after=${after}` : ''}`, { signal }),
  })
  const value = report.data
  return <div className="delivery-page">
    <form className="search-form" onSubmit={event => {
      event.preventDefault()
      if (!isId(id)) return
      if (route === id && after === undefined) void report.refetch()
      history.current = []
      setAfter(undefined)
      setRoute(id)
    }}>
      <TextField label="Relay route ID" size="small" fullWidth value={input} onChange={event => setInput(event.target.value)}
        slotProps={{ htmlInput: { maxLength: 60, spellCheck: false } }} />
      <Button variant="contained" type="submit" disabled={!isId(id) || report.isFetching}>Look up</Button>
    </form>
    {route && report.isPending && <div className="loading" role="status"><CircularProgress size={20} /> Loading relay evidence</div>}
    {report.error && <Alert severity="error">{report.error.message}</Alert>}
    {value && <section className="panel section">
      <h2>Route evidence</h2>
      {value.enabled && value.authorization && value.authorization.state !== 'GRANT_CURRENT' &&
        <Alert severity="warning">
          {stateLabel(value.authorization.state)}. Review relay authorization before retrying delivery.
        </Alert>}
      <dl className="details">
        <div><dt>Configured state</dt><dd>{value.enabled ? 'Enabled' : 'Disabled'}</dd></div>
        <div><dt>Destination ID</dt><dd className="opaque">{value.destinationId}</dd></div>
        <div><dt>Current grant generation</dt><dd>{value.currentGrant?.grantEpoch ?? 'Unavailable'}</dd></div>
        <div><dt>Current relay ID</dt><dd className="opaque">{value.currentGrant?.relayId ?? 'Unavailable'}</dd></div>
        {value.authorization?.startsAtUtc && <div><dt>Grant valid from</dt><dd>{timestamp(value.authorization.startsAtUtc)}</dd></div>}
        {value.authorization?.expiresAtUtc && <div><dt>Grant expires</dt><dd>{timestamp(value.authorization.expiresAtUtc)}</dd></div>}
      </dl>
      {value.events.length === 0 && <p>No published events on this page.</p>}
      {value.events.map(item => <section className="delivery-record" key={item.eventId}>
        <div className="status-heading"><span className="pill">{stateLabel(item.handoffState)}</span>
          <span>{stateLabel(item.applicationState)}</span></div>
        {item.grantState === 'RECONCILIATION_REQUIRED' && <Alert severity="warning">
          The recorded handoff belongs to a different or inactive grant and requires reconciliation.
        </Alert>}
        <dl className="details">
          <div><dt>Event ID</dt><dd className="opaque">{item.eventId}</dd></div>
          <div><dt>Result revision</dt><dd>{item.revision}</dd></div>
          <div><dt>Event published</dt><dd>{timestamp(item.publishedAtUtc)}</dd></div>
          <div><dt>Relay accepted</dt><dd>{timestamp(item.handoff?.recordedAtUtc)}</dd></div>
          <div><dt>Handoff ID</dt><dd className="opaque">{item.handoff?.handoffId ?? 'Unavailable'}</dd></div>
          <div><dt>Handoff grant generation</dt><dd>{item.handoff?.grantEpoch ?? 'Unavailable'}</dd></div>
          <div><dt>Application receipt</dt><dd className="opaque">{item.application?.applicationReceiptId ?? 'Unavailable'}</dd></div>
          <div><dt>Application outcome recorded</dt><dd>{timestamp(item.application?.recordedAtUtc)}</dd></div>
        </dl>
      </section>)}
      <div className="pagination">
        <Button disabled={history.current.length === 0} onClick={() => setAfter(history.current.pop())}>Previous</Button>
        <Button disabled={!value.nextCursor} onClick={() => {
          if (value.nextCursor) {
            history.current.push(after)
            setAfter(value.nextCursor)
          }
        }}>Next</Button>
      </div>
    </section>}
  </div>
}
