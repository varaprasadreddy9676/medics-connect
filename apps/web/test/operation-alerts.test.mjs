import assert from 'node:assert/strict'
import { test } from 'node:test'
import { operationAlerts } from '../src/pages/operationAlerts.ts'

function snapshot() {
  return {
    facilityId: '01234567-89ab-4def-8123-456789abcdef',
    observedAtUtc: '2027-01-01T13:00:00Z',
    acquisition: { pending: 1, leased: 0, held: 0, oldestPendingAgeSeconds: 300, lastReceiptAtUtc: null },
    holdCodes: [],
    delivery: [{ state: 'TRANSPORT_ACCEPTED', count: 5 }, { state: 'APPLICATION_CONFIRMED', count: 1 }],
  }
}

test('alerts on the configured acquisition age, including the exact threshold', () => {
  const data = snapshot()
  assert.deepEqual(operationAlerts(data), [])
  assert.deepEqual(operationAlerts(data, 301), [])
  assert.deepEqual(operationAlerts(data, 300).map(({ id, count }) => [id, count]), [['acquisition-backlog', 300]])
  data.acquisition.oldestPendingAgeSeconds = null
  assert.deepEqual(operationAlerts(data, 300), [])
})

test('surfaces operational failures and uncertainty only from available counts', () => {
  const data = snapshot()
  data.acquisition.held = 2
  data.delivery.push({ state: 'UNCERTAIN', count: 3 }, { state: 'DEAD_LETTER', count: 4 },
    { state: 'APPLICATION_REJECTED', count: 5 })
  data.captureCommands = { availability: 'AVAILABLE', counts: [{ state: 'UNCERTAIN', count: 6 }] }
  data.relayOutcomes = { availability: 'LIMIT_EXCEEDED', counts: [{ state: 'APPLICATION_REJECTED', count: 7 }] }
  assert.deepEqual(operationAlerts(data).map(({ id, count }) => [id, count]), [
    ['acquisition-hold', 2], ['delivery-stopped', 4], ['delivery-uncertain', 3],
    ['delivery-rejected', 5], ['capture-uncertain', 6],
  ])
  data.relayOutcomes.availability = 'AVAILABLE'
  assert.equal(operationAlerts(data).at(-1).id, 'relay-rejected')
})

test('direct transport acceptance does not imply application confirmation or rejection', () => {
  const data = snapshot()
  data.directDelivery = { availability: 'AVAILABLE', counts: [{ state: 'TRANSPORT_ACCEPTED', count: 4 }] }
  assert.deepEqual(operationAlerts(data), [])
  data.directDelivery.counts.push({ state: 'UNCERTAIN', count: 2 }, { state: 'APPLICATION_REJECTED', count: 1 })
  assert.deepEqual(operationAlerts(data).map(({ id, count }) => [id, count]), [
    ['direct-delivery-uncertain', 2], ['direct-delivery-rejected', 1],
  ])
  data.directDelivery.availability = 'LIMIT_EXCEEDED'
  assert.deepEqual(operationAlerts(data), [])
})

test('reports V2 parser backlog and holds independently of V1 and hides unavailable counts', () => {
  const data = {
    acquisition: { pending: 0, leased: 0, held: 0, oldestPendingAgeSeconds: null, lastReceiptAtUtc: null },
    delivery: [],
    captureAcquisition: { availability: 'AVAILABLE', pending: 1, leased: 1, held: 2, oldestPendingAgeSeconds: 300 },
  }
  assert.deepEqual(operationAlerts(data, 300).map(({ id, count }) => [id, count]), [
    ['capture-parser-backlog', 300], ['capture-parser-hold', 2],
  ])
  assert.deepEqual(operationAlerts(data, 301).map(({ id }) => id), ['capture-parser-hold'])
  data.captureAcquisition.availability = 'LIMIT_EXCEEDED'
  assert.deepEqual(operationAlerts(data, 300), [])
})

test('uses a separate overdue-confirmation threshold and only reports measured delivery ages', () => {
  const data = snapshot()
  data.directDelivery = { availability: 'AVAILABLE', counts: [], oldestPendingAgeSeconds: 600 }
  data.relayOutcomes = { availability: 'LIMIT_EXCEEDED', counts: [], oldestPendingAgeSeconds: 900 }
  assert.deepEqual(operationAlerts(data), [])
  assert.deepEqual(operationAlerts(data, undefined, 601), [])
  assert.deepEqual(operationAlerts(data, undefined, 600).map(({ id, count }) => [id, count]), [
    ['direct-delivery-backlog', 600],
  ])
  data.relayOutcomes.availability = 'AVAILABLE'
  delete data.directDelivery.oldestPendingAgeSeconds
  assert.deepEqual(operationAlerts(data, undefined, 600).map(({ id, count }) => [id, count]), [
    ['relay-delivery-backlog', 900],
  ])
})
