import { useEffect, useRef, useState } from 'react'
import { Alert, Button, Stack, Typography } from '@mui/material'
import { ApiError, type Api } from '../api'
import { canonicalId } from './HisCaptureState'

type Preview = { schemaVersion: '2.0'; commandId: string; artifactRawId: string; sha256: string; mediaType: 'text/plain'; text: string }
type View = { state: 'idle' | 'loading' | 'unavailable' | 'failed' } | { state: 'loaded'; preview: Preview }

async function readPreview(value: unknown, commandId: string): Promise<Preview> {
  const preview = value as Partial<Preview> | null
  if (!preview || preview.schemaVersion !== '2.0' || preview.commandId !== commandId || !canonicalId(preview.artifactRawId) ||
    preview.mediaType !== 'text/plain' || typeof preview.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(preview.sha256) ||
    typeof preview.text !== 'string' || preview.text.length > 32_768)
    throw new Error('Invalid linked artifact preview.')

  const bytes = new TextEncoder().encode(preview.text)
  if (bytes.length === 0 || bytes.length > 32_768) throw new Error('Invalid linked artifact preview size.')
  const checksum = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  const sha256 = Array.from(checksum, byte => byte.toString(16).padStart(2, '0')).join('')
  if (sha256 !== preview.sha256) throw new Error('The preview does not match the linked artifact.')
  return preview as Preview
}

export default function HisCaptureArtifactPreview({ api, commandId }: { api: Api; commandId: string }) {
  const [view, setView] = useState<View>({ state: 'idle' })
  const pending = useRef<AbortController | null>(null)
  useEffect(() => () => pending.current?.abort(), [])

  async function load() {
    pending.current?.abort()
    const controller = new AbortController()
    pending.current = controller
    setView({ state: 'loading' })
    try {
      const preview = await readPreview(await api<unknown>(`/api/v2/capture-commands/${commandId}/artifact-preview`, {
        signal: controller.signal,
      }), commandId)
      if (!controller.signal.aborted) setView({ state: 'loaded', preview })
    } catch (error) {
      if (!controller.signal.aborted) setView({ state: error instanceof ApiError && (error.status === 404 || error.status === 403)
        ? 'unavailable' : 'failed' })
    }
  }

  return <Stack component="section" aria-label="Linked source artifact" spacing={1}>
    <Button variant="outlined" disabled={view.state === 'loading'} onClick={() => void load()}>Load artifact preview</Button>
    {view.state === 'loading' && <Alert role="status" severity="info">Loading the linked artifact.</Alert>}
    {view.state === 'unavailable' && <Alert role="status" severity="info">An authorized artifact preview is unavailable.</Alert>}
    {view.state === 'failed' && <Alert role="status" severity="error">The artifact preview could not be verified.</Alert>}
    {view.state === 'loaded' && <>
      <Typography component="h3" variant="subtitle1">Source artifact</Typography>
      <Typography variant="body2">SHA-256 <code style={{ overflowWrap: 'anywhere' }}>{view.preview.sha256}</code></Typography>
      <Typography component="pre" variant="body2" tabIndex={0} aria-label="Original artifact text"
        sx={{ maxHeight: '18rem', overflow: 'auto', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', m: 0 }}>
        {view.preview.text}
      </Typography>
    </>}
  </Stack>
}
