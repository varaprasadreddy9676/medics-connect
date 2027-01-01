import type Keycloak from 'keycloak-js'

export class ApiError extends Error {
  constructor(readonly status: number, readonly code: string) {
    super(status === 403 ? 'You do not have access to this action or facility.'
      : status === 404 ? 'The requested item is unavailable in your facility.'
      : status === 409 ? 'The record changed. Refresh it before trying again.'
      : status === 422 ? 'The required evidence or authority could not be verified.'
      : status === 429 ? 'The service is busy. Wait a moment and try again.'
      : status === 401 ? 'Your session has expired. Sign in again.'
      : 'The service could not complete this request.')
  }
}

type Options = { signal?: AbortSignal; body?: unknown; idempotencyKey?: string }

export function createApi(auth: Keycloak, facilityId?: string) {
  return async function request<T>(path: string, { signal, body, idempotencyKey }: Options = {}): Promise<T> {
    if (!path.startsWith('/api/') || !auth.authenticated) throw new ApiError(401, 'AUTH_REQUIRED')
    const url = new URL(path, window.location.origin)
    if (url.origin !== window.location.origin) throw new ApiError(400, 'BAD_ORIGIN')
    if (facilityId) url.searchParams.set('facilityId', facilityId)
    try {
      await auth.updateToken(25)
      if (!auth.token) throw new Error('Session expired.')
    } catch {
      auth.clearToken()
      throw new ApiError(401, 'SESSION_EXPIRED')
    }

    const headers = new Headers({ Accept: 'application/json', Authorization: `Bearer ${auth.token}` })
    if (body !== undefined) headers.set('Content-Type', 'application/json')
    if (idempotencyKey) headers.set('Idempotency-Key', idempotencyKey)
    const deadline = AbortSignal.timeout(12000)
    const response = await fetch(url, {
      method: body === undefined ? 'GET' : 'POST',
      headers, body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store', redirect: 'error', credentials: 'omit',
      signal: signal ? AbortSignal.any([signal, deadline]) : deadline,
    })
    if (response.status === 401) auth.clearToken()
    if (!response.ok) {
      const problem = await response.json().catch(() => ({})) as { code?: string }
      throw new ApiError(response.status, /^[A-Z0-9_]{1,100}$/.test(problem.code ?? '') ? problem.code! : 'REQUEST_FAILED')
    }
    return await response.json() as T
  }
}

export type Api = ReturnType<typeof createApi>
export type OperationsCountGroup = {
  availability: 'AVAILABLE' | 'UNAVAILABLE' | 'LIMIT_EXCEEDED'
  counts: { state: string; count: number }[]
  oldestPendingAgeSeconds?: number
}
export type FacilityHealth = {
  facilityId: string
  observedAtUtc: string
  acquisition: { pending: number; leased: number; held: number; oldestPendingAgeSeconds: number | null; lastReceiptAtUtc: string | null }
  delivery: { state: string; count: number }[]
  holdCodes: { code: string; count: number }[]
  captureAcquisition?:
    | { availability: 'AVAILABLE'; pending: number; leased: number; held: number; oldestPendingAgeSeconds: number | null }
    | { availability: 'UNAVAILABLE' | 'LIMIT_EXCEEDED'; pending: null; leased: null; held: null; oldestPendingAgeSeconds: null }
  captureCommands?: OperationsCountGroup
  capturePolicy?: OperationsCountGroup
  relayOutcomes?: OperationsCountGroup
  directDelivery?: OperationsCountGroup
}

export type ReviewSummary = { reviewId: string; state: string; reason: string | null; expectedVersion: number }
export type ReviewPage = { items: ReviewSummary[]; nextCursor: string | null }
export type ReviewDetail = ReviewSummary & {
  context: { id: string; version: number; state: string; sourceVersion: number; recordedAt: string } | null
  evidence: { rawId: string; receiptId: string; payloadSha256: string; profileLockSha256: string;
    receivedAtUtc: string; cloudReceivedAtUtc: string; sourceIdentifier: string | null; issuer: string | null;
    right: string | null; left: string | null; sourceStatus: string | null }
}

export type DeliveryStatus = { eventId: string; deliveries: { destinationId: string; state: string; attemptCount: number;
  lastError: string | null; resultId: string; revision: number }[] }

export const isId = (value: string) => /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)

export function timestamp(value?: string | null) {
  if (!value) return 'Unavailable'
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? 'Unavailable'
    : new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(parsed)
}

export function stateLabel(value: string) {
  const labels: Record<string, string> = { DONE: 'Awaiting review', LEASED: 'Processing', ELIGIBLE: 'Technically approved',
    TRANSPORT_ACCEPTED: 'Waiting for application receipt', APPLICATION_CONFIRMED: 'Application confirmed',
    DEAD_LETTER: 'Delivery stopped' }
  return labels[value] ?? value.toLowerCase().replaceAll('_', ' ').replace(/^./, char => char.toUpperCase())
}
