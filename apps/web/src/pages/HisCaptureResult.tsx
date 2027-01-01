import { useEffect, useState } from 'react'
import { Alert, Button, Paper, Stack, Table, TableBody, TableCell, TableHead, TableRow, Typography } from '@mui/material'
import { ApiError, type Api } from '../api'
import { canonicalId } from './HisCaptureState'
import HisCaptureArtifactPreview from './HisCaptureArtifactPreview'

type Observation = {
  position: number
  sourceField: string
  laterality: string
  valueOriginal: string
  unitProfileDeclared: string | null
}
type Result = {
  schemaVersion: '2.0'
  commandId: string
  resultId: string
  revision: number
  representationSha256: string
  observations: Observation[]
  sourceObservedAtUtc: string | null
}
type Load = { state: 'loading' | 'pending' | 'unavailable' } | { state: 'available'; result: Result }

const expected = [[1, 'R', 'RIGHT'], [2, 'L', 'LEFT']] as const
const decimal = /^[0-9]{1,6}(?:\.[0-9]{1,6})?$/
const digest = /^[0-9a-f]{64}$/
const utc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

function readResult(value: unknown, commandId: string): Result {
  const result = value as Partial<Result> | null
  if (!result || result.schemaVersion !== '2.0' || result.commandId !== commandId || !canonicalId(result.resultId) ||
      typeof result.revision !== 'number' || !Number.isSafeInteger(result.revision) || result.revision < 1 ||
      typeof result.representationSha256 !== 'string' || !digest.test(result.representationSha256) ||
      (result.sourceObservedAtUtc !== null && (typeof result.sourceObservedAtUtc !== 'string' ||
        !utc.test(result.sourceObservedAtUtc) || !Number.isFinite(Date.parse(result.sourceObservedAtUtc)))) ||
      !Array.isArray(result.observations) || result.observations.length !== expected.length)
    throw new Error('Invalid capture result.')

  for (const [index, [position, sourceField, laterality]] of expected.entries()) {
    const item = result.observations[index]
    if (!item || item.position !== position || item.sourceField !== sourceField || item.laterality !== laterality ||
        typeof item.valueOriginal !== 'string' || !decimal.test(item.valueOriginal) ||
        (item.unitProfileDeclared !== null && (typeof item.unitProfileDeclared !== 'string' ||
          !/^[!-~]{1,64}$/.test(item.unitProfileDeclared))))
      throw new Error('Invalid capture observation.')
  }
  return result as Result
}

export default function HisCaptureResult({ api, commandId, artifactPreview }: { api: Api; commandId?: string; artifactPreview?: boolean }) {
  const [load, setLoad] = useState<Load>({ state: 'loading' })
  const [retry, setRetry] = useState(0)

  useEffect(() => {
    if (!commandId) return
    const controller = new AbortController()
    setLoad({ state: 'loading' })
    async function check(id: string) {
      try {
        const result = readResult(await api<unknown>(`/api/v2/capture-commands/${id}/result`, {
          signal: controller.signal,
        }), id)
        if (!controller.signal.aborted) setLoad({ state: 'available', result })
      } catch (error) {
        if (controller.signal.aborted) return
        setLoad({ state: error instanceof ApiError && error.status === 404 ? 'pending' : 'unavailable' })
      }
    }
    void check(commandId)
    return () => controller.abort()
  }, [api, commandId, retry])

  return <Paper className="workspace-panel" variant="outlined" component="section" aria-label="Eligible capture result">
    <Stack spacing={2} sx={{ p: 2 }}>
      <Typography component="h2" variant="h6">Eligible capture result</Typography>
      {!commandId ? <Alert severity="info">Waiting for the selected capture command to complete.</Alert>
        : load.state === 'loading' ? <Alert role="status" severity="info">Checking for an eligible result.</Alert>
          : load.state === 'pending' ? <Alert role="status" severity="info">No eligible result is available for this command yet.</Alert>
            : load.state === 'unavailable' ? <Alert severity="error">The eligible result could not be verified.</Alert>
              : null}
      {commandId && load.state === 'available' && load.result.commandId === commandId && <>
        <Alert role="status" severity="success">Eligible result available.</Alert>
        <dl>
          <dt>Command ID</dt><dd><code>{load.result.commandId}</code></dd>
          <dt>Result ID</dt><dd><code>{load.result.resultId}</code></dd>
          <dt>Revision</dt><dd>{load.result.revision}</dd>
          <dt>Representation SHA-256</dt><dd><code style={{ overflowWrap: 'anywhere' }}>{load.result.representationSha256}</code></dd>
          <dt>Source observation time</dt>
          <dd>{load.result.sourceObservedAtUtc === null ? 'Unavailable'
            : <time dateTime={load.result.sourceObservedAtUtc}>{load.result.sourceObservedAtUtc}</time>}</dd>
        </dl>
        <Table size="small" aria-label="Original capture observations">
          <TableHead><TableRow><TableCell>Source field</TableCell><TableCell>Laterality</TableCell>
            <TableCell>Original value</TableCell><TableCell>Profile unit</TableCell></TableRow></TableHead>
          <TableBody>{load.result.observations.map(item => <TableRow key={item.position}>
            <TableCell>{item.sourceField}</TableCell><TableCell>{item.laterality}</TableCell>
            <TableCell>{item.valueOriginal}</TableCell><TableCell>{item.unitProfileDeclared ?? 'Unspecified'}</TableCell>
          </TableRow>)}</TableBody>
        </Table>
        {artifactPreview && <HisCaptureArtifactPreview key={commandId} api={api} commandId={commandId} />}
      </>}
      {commandId && <Button variant="outlined" disabled={load.state === 'loading'} onClick={() => {
        setLoad({ state: 'loading' })
        setRetry(current => current + 1)
      }}>Check eligible result</Button>}
    </Stack>
  </Paper>
}
