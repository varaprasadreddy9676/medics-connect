import { isId } from '../api'

export const fields = {
  contextId: 'Context ID', issuanceId: 'Issuance ID', contextVersion: 'Issuance version',
  assignmentId: 'Assignment ID', generation: 'Assignment generation', deviceSessionId: 'Device session ID',
}
export type Fields = Record<keyof typeof fields, string>
export type Command = { commandId: string; version: number; state: string; deadlineUtc: string; deadlineElapsed?: boolean }
export type CaptureRequest = Omit<Fields, 'contextVersion'> & {
  contextVersion: number; schemaVersion: '2.0'; capability: 'REFERENCE_ACQUIRE'; requestedDeadlineUtc: string
}
export type Pending = { body: CaptureRequest; key: string }
export type CaptureState = { pending?: Pending; command?: Command }
export const emptyFields = { contextId: '', issuanceId: '', contextVersion: '', assignmentId: '', generation: '', deviceSessionId: '' }
export const canonicalId = (value: unknown): value is string =>
  typeof value === 'string' && isId(value) && value !== '00000000-0000-0000-0000-000000000000'
const positiveInteger = /^[1-9][0-9]{0,18}$/
const states = ['REQUESTED', 'ACCEPTED', 'ARMED', 'EXECUTING', 'COMPLETED', 'CANCELLED', 'UNCERTAIN', 'EXPIRED', 'FAILED']
const terminal = ['COMPLETED', 'CANCELLED', 'EXPIRED', 'FAILED']

export const validFields = (value: Fields) =>
  [value.contextId, value.issuanceId, value.assignmentId, value.deviceSessionId].every(canonicalId) &&
  positiveInteger.test(value.contextVersion) && Number(value.contextVersion) <= 2147483647 &&
  positiveInteger.test(value.generation) && BigInt(value.generation) <= 9223372036854775807n

export const unresolved = (command?: Command) => command !== undefined &&
  !terminal.includes(command.state) && !(command.state === 'REQUESTED' && command.deadlineElapsed === true)

const timestamp = (value: unknown): value is string =>
  typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) &&
  Number.isFinite(Date.parse(value))
const hasKeys = (value: object, keys: string[]) => Object.keys(value).every(key => keys.includes(key))

export function readCommand(value: unknown, expected?: string): Command {
  const row = value as Partial<Command> | null
  if (!row || !hasKeys(row, ['commandId', 'version', 'state', 'deadlineUtc', 'deadlineElapsed']) ||
      !canonicalId(row.commandId) || (expected && row.commandId !== expected) ||
      typeof row.version !== 'number' || !Number.isSafeInteger(row.version) || row.version < 1 ||
      typeof row.state !== 'string' || !states.includes(row.state) || !timestamp(row.deadlineUtc) ||
      (row.deadlineElapsed !== undefined && typeof row.deadlineElapsed !== 'boolean'))
    throw new Error('Invalid capture status.')
  return row as Command
}

export function requestFields(body: CaptureRequest): Fields {
  return { contextId: body.contextId, issuanceId: body.issuanceId, contextVersion: String(body.contextVersion),
    assignmentId: body.assignmentId, generation: body.generation, deviceSessionId: body.deviceSessionId }
}

export async function storageKey(scope: string) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(scope))
  return 'dc-his-capture-v1:' + Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
}

export function readState(key: string): CaptureState {
  const raw = window.sessionStorage.getItem(key)
  if (raw === null) return {}
  if (raw.length > 4096) throw new Error('Invalid capture state.')
  const value = JSON.parse(raw) as CaptureState | null
  if (!value || Array.isArray(value) || typeof value !== 'object' || !hasKeys(value, ['command', 'pending']))
    throw new Error('Invalid capture state.')
  if (value.command !== undefined) readCommand(value.command)
  if (value.pending !== undefined) {
    const pending = value.pending
    const body = pending?.body
    if (!body || !hasKeys(pending, ['body', 'key']) || !canonicalId(pending.key) ||
        !hasKeys(body, [...Object.keys(fields), 'schemaVersion', 'capability', 'requestedDeadlineUtc']) ||
        body.schemaVersion !== '2.0' || body.capability !== 'REFERENCE_ACQUIRE' ||
        typeof body.contextVersion !== 'number' || typeof body.generation !== 'string' ||
        !timestamp(body.requestedDeadlineUtc) || !validFields(requestFields(body)) || unresolved(value.command))
      throw new Error('Invalid pending capture.')
  }
  return value
}
