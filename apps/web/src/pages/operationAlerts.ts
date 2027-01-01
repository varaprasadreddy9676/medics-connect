import type { FacilityHealth } from '../api'

const count = (items: FacilityHealth['delivery'], state: string) =>
  items.find(item => item.state === state)?.count ?? 0

export function operationAlerts(snapshot: FacilityHealth, maxPendingAgeSeconds?: number, maxDeliveryAgeSeconds?: number) {
  const captureAcquisition = snapshot.captureAcquisition?.availability === 'AVAILABLE' ? snapshot.captureAcquisition : null
  const captureAge = captureAcquisition?.oldestPendingAgeSeconds ?? null
  const capture = snapshot.captureCommands
  const relay = snapshot.relayOutcomes
  const direct = snapshot.directDelivery
  const directCounts = direct?.availability === 'AVAILABLE' ? direct.counts : []
  const overdueDelivery = (group: FacilityHealth['directDelivery']) => {
    const age = group?.availability === 'AVAILABLE' ? group.oldestPendingAgeSeconds : undefined
    return age !== undefined && maxDeliveryAgeSeconds !== undefined && age >= maxDeliveryAgeSeconds ? age : 0
  }
  const pendingAge = snapshot.acquisition.oldestPendingAgeSeconds
  return [
    { id: 'acquisition-backlog', severity: 'warning', count: pendingAge !== null &&
      maxPendingAgeSeconds !== undefined && pendingAge >= maxPendingAgeSeconds ? pendingAge : 0,
      message: 'Seconds since the oldest pending V1 acquisition. Check the acquisition worker and parser.' },
    { id: 'acquisition-hold', severity: 'warning', count: snapshot.acquisition.held,
      message: 'V1 acquisitions are held. Review the hold reasons below.' },
    { id: 'delivery-stopped', severity: 'error', count: count(snapshot.delivery, 'DEAD_LETTER'),
      message: 'V1 deliveries have stopped. Review the destination and recorded failure.' },
    { id: 'delivery-uncertain', severity: 'error', count: count(snapshot.delivery, 'UNCERTAIN'),
      message: 'V1 delivery outcomes are uncertain. Reconcile the receiving application before any retry.' },
    { id: 'delivery-rejected', severity: 'warning', count: count(snapshot.delivery, 'APPLICATION_REJECTED'),
      message: 'V1 application rejections are recorded. Review the receiving application outcome.' },
    { id: 'capture-parser-backlog', severity: 'warning', count: captureAge !== null &&
      maxPendingAgeSeconds !== undefined && captureAge >= maxPendingAgeSeconds ? captureAge : 0,
      message: 'Seconds since the oldest pending V2 capture. Check the capture parser and worker.' },
    { id: 'capture-parser-hold', severity: 'warning', count: captureAcquisition?.held ?? 0,
      message: 'V2 capture records are held by the parser. Review the scoped capture evidence.' },
    { id: 'capture-uncertain', severity: 'error', count: capture?.availability === 'AVAILABLE'
      ? count(capture.counts, 'UNCERTAIN') : 0,
      message: 'V2 capture outcomes are uncertain. Verify the instrument and HIS session before requesting capture again.' },
    { id: 'direct-delivery-backlog', severity: 'warning', count: overdueDelivery(direct),
      message: 'Seconds since the oldest unconfirmed direct HIS delivery. Check the route and receiving application.' },
    { id: 'relay-delivery-backlog', severity: 'warning', count: overdueDelivery(relay),
      message: 'Seconds since the oldest unconfirmed relay delivery. Check handoff and the receiving application.' },
    { id: 'direct-delivery-uncertain', severity: 'error', count: count(directCounts, 'UNCERTAIN'),
      message: 'Direct HIS delivery outcomes are uncertain. Reconcile the receiving application before any retry.' },
    { id: 'direct-delivery-stopped', severity: 'error', count: count(directCounts, 'DEAD_LETTER'),
      message: 'Direct HIS deliveries have stopped. Review the route and recorded failure.' },
    { id: 'direct-delivery-rejected', severity: 'warning', count: count(directCounts, 'APPLICATION_REJECTED'),
      message: 'Signed direct HIS rejections are recorded. Review the application receipt.' },
    { id: 'relay-rejected', severity: 'warning', count: relay?.availability === 'AVAILABLE'
      ? count(relay.counts, 'APPLICATION_REJECTED') : 0,
      message: 'Relay application rejections are recorded. Reconcile the receiving application receipt.' },
  ].filter(alert => alert.count > 0)
}
