import { Alert, Button, CircularProgress } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import type { Api, FacilityHealth, OperationsCountGroup } from '../api'
import { stateLabel, timestamp } from '../api'
import { operationAlerts } from './operationAlerts'

const numbers = new Intl.NumberFormat()

export default function Overview({ api, maxPendingAgeSeconds, maxDeliveryAgeSeconds, directDeliveryExpected }: {
  api: Api
  maxPendingAgeSeconds?: number
  maxDeliveryAgeSeconds?: number
  directDeliveryExpected?: boolean
}) {
  const health = useQuery({
    queryKey: ['facility-health'],
    queryFn: ({ signal }) => api<FacilityHealth>('/api/v1/operations/health', { signal }),
    refetchInterval: 30_000,
  })
  const snapshot = health.data
  const alerts = snapshot ? operationAlerts(snapshot, maxPendingAgeSeconds, maxDeliveryAgeSeconds) : []
  return <>
    <div className="page-actions">
      <p>{snapshot ? `Updated ${timestamp(snapshot.observedAtUtc)}` : 'Facility acquisition and delivery status'}</p>
      <Button variant="outlined" disabled={health.isFetching} onClick={() => void health.refetch()}>Refresh</Button>
    </div>
    {health.isPending && <div className="loading" role="status"><CircularProgress size={20} /> Loading facility status</div>}
    {health.error && <Alert severity="error">{snapshot ? 'The last refresh failed. The previous snapshot is shown.' : health.error.message}</Alert>}
    {alerts.length > 0 && <section className="panel section" aria-label="Operational alerts">
      <h2>Operational alerts</h2>
      <ul className="status-list">{alerts.map(alert => <li key={alert.id}>
        <span><strong>{alert.severity === 'error' ? 'Action required' : 'Review'}</strong> · {alert.message}</span>
        <strong>{numbers.format(alert.count)}</strong>
      </li>)}</ul>
    </section>}
    {snapshot && <>
      <section className="metrics" aria-label="V1 acquisition summary">
        <div className="panel metric"><span>V1 pending</span><strong>{numbers.format(snapshot.acquisition.pending)}</strong>
          <small>{snapshot.acquisition.oldestPendingAgeSeconds === null ? 'No pending acquisition' : `Oldest in process · ${numbers.format(snapshot.acquisition.oldestPendingAgeSeconds)} seconds`}</small></div>
        <div className="panel metric"><span>V1 processing</span><strong>{numbers.format(snapshot.acquisition.leased)}</strong>
          <small>Acquisitions with an active worker lease</small></div>
        <div className="panel metric"><span>V1 held</span><strong>{numbers.format(snapshot.acquisition.held)}</strong>
          <small>Acquisitions awaiting resolution</small></div>
        <div className="panel metric"><span>Latest V1 acquisition receipt</span><strong className="metric-time">{timestamp(snapshot.acquisition.lastReceiptAtUtc)}</strong>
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
          <h2>V1 acquisition holds</h2>
          <ul className="status-list">{snapshot.holdCodes.map(item => <li key={item.code}>
            <span>{stateLabel(item.code)}</span><strong>{numbers.format(item.count)}</strong>
          </li>)}</ul>
          {snapshot.holdCodes.length === 0 && <p>No active acquisition holds.</p>}
        </section>
      </div>
      <div className="split">
        <CaptureAcquisitionSection acquisition={snapshot.captureAcquisition} />
        <CountSection title="V2 capture commands" group={snapshot.captureCommands} empty="No active commands or uncertain outcomes recorded." />
        <CountSection title="V2 capture policy" group={snapshot.capturePolicy} empty="No capture holds or pending reviews recorded." />
        <CountSection title="Relay outcomes" group={snapshot.relayOutcomes} empty="No events on enabled relay routes." />
        {(directDeliveryExpected || (snapshot.directDelivery && snapshot.directDelivery.availability !== 'UNAVAILABLE')) &&
          <CountSection title="Direct HIS delivery" group={snapshot.directDelivery} empty="No direct deliveries recorded." />}
      </div>
    </>}
  </>
}

function CaptureAcquisitionSection({ acquisition }: { acquisition?: FacilityHealth['captureAcquisition'] }) {
  return <section className="panel section">
    <h2>V2 capture parser</h2>
    {acquisition?.availability === 'AVAILABLE' ? <>
      <ul className="status-list">
        <li><span>Pending</span><strong>{numbers.format(acquisition.pending)}</strong></li>
        <li><span>Processing</span><strong>{numbers.format(acquisition.leased)}</strong></li>
        <li><span>Held</span><strong>{numbers.format(acquisition.held)}</strong></li>
      </ul>
      {acquisition.oldestPendingAgeSeconds !== null &&
        <p>Oldest in process · {numbers.format(acquisition.oldestPendingAgeSeconds)} seconds</p>}
    </> : acquisition?.availability === 'LIMIT_EXCEEDED' ?
      <p>Too many active records for an exact count in this summary.</p> :
      <p>Counts unavailable for this facility.</p>}
  </section>
}

function CountSection({ title, group, empty }: { title: string; group?: OperationsCountGroup; empty: string }) {
  return <section className="panel section">
    <h2>{title}</h2>
    {!group || group.availability === 'UNAVAILABLE' ? <p>Counts unavailable for this facility.</p> :
      group.availability === 'LIMIT_EXCEEDED' ? <p>Too many records for an exact count in this summary.</p> :
      group.counts.length === 0 ? <p>{empty}</p> :
      <ul className="status-list">{group.counts.map(item => <li key={item.state}>
        <span>{stateLabel(item.state)}</span><strong>{numbers.format(item.count)}</strong>
      </li>)}</ul>}
    {group?.availability === 'AVAILABLE' && group.oldestPendingAgeSeconds !== undefined &&
      <p>Oldest awaiting confirmation · {numbers.format(group.oldestPendingAgeSeconds)} seconds</p>}
  </section>
}
