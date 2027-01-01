import { Alert, Button, CircularProgress } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import type { Api, FacilityHealth } from '../api'
import { stateLabel, timestamp } from '../api'

const numbers = new Intl.NumberFormat()

export default function Overview({ api }: { api: Api }) {
  const health = useQuery({
    queryKey: ['facility-health'],
    queryFn: ({ signal }) => api<FacilityHealth>('/api/v1/operations/health', { signal }),
    refetchInterval: 30_000,
  })
  const snapshot = health.data
  return <>
    <div className="page-actions">
      <p>{snapshot ? `Updated ${timestamp(snapshot.observedAtUtc)}` : 'Facility acquisition and delivery status'}</p>
      <Button variant="outlined" disabled={health.isFetching} onClick={() => void health.refetch()}>Refresh</Button>
    </div>
    {health.isPending && <div className="loading" role="status"><CircularProgress size={20} /> Loading facility status</div>}
    {health.error && <Alert severity="error">{snapshot ? 'The last refresh failed. The previous snapshot is shown.' : health.error.message}</Alert>}
    {snapshot && <>
      <section className="metrics" aria-label="Acquisition summary">
        <div className="panel metric"><span>Pending</span><strong>{numbers.format(snapshot.acquisition.pending)}</strong>
          <small>{snapshot.acquisition.oldestPendingAgeSeconds === null ? 'No pending acquisition' : `Oldest in process · ${numbers.format(snapshot.acquisition.oldestPendingAgeSeconds)} seconds`}</small></div>
        <div className="panel metric"><span>Processing</span><strong>{numbers.format(snapshot.acquisition.leased)}</strong>
          <small>Acquisitions with an active worker lease</small></div>
        <div className="panel metric"><span>Held</span><strong>{numbers.format(snapshot.acquisition.held)}</strong>
          <small>Acquisitions awaiting resolution</small></div>
        <div className="panel metric"><span>Latest acquisition receipt</span><strong className="metric-time">{timestamp(snapshot.acquisition.lastReceiptAtUtc)}</strong>
          <small>Durable receipt recorded by the cloud</small></div>
      </section>
      <div className="split">
        <section className="panel section">
          <h2>Delivery states</h2>
          <ul className="status-list">{snapshot.delivery.map(item => <li key={item.state}>
            <span>{stateLabel(item.state)}</span><strong>{numbers.format(item.count)}</strong>
          </li>)}</ul>
          {snapshot.delivery.length === 0 && <p>No deliveries recorded.</p>}
        </section>
        <section className="panel section">
          <h2>Acquisition holds</h2>
          <ul className="status-list">{snapshot.holdCodes.map(item => <li key={item.code}>
            <span>{stateLabel(item.code)}</span><strong>{numbers.format(item.count)}</strong>
          </li>)}</ul>
          {snapshot.holdCodes.length === 0 && <p>No active acquisition holds.</p>}
        </section>
      </div>
    </>}
  </>
}
