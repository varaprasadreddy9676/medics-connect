import { useState } from 'react'
import { Alert, Button, MenuItem, TextField } from '@mui/material'
import { useMutation } from '@tanstack/react-query'
import type { Api } from '../api'
import { stateLabel } from '../api'

type Parser = { packageId: string; packageVersion: string; manifestSha256: string; archiveSha256: string; mappingVersion: string }
type Preview = { state: 'DRAFT_ONLY' | 'HELD'; reasonCode: string; draftSha256: string | null; deterministicLockBase64: string | null;
  fixtures: { fixtureId: string; evidenceSha256: string; disposition: string; matchesExpected: boolean;
    observations: { position: number; sourceField: string; laterality: string; valueOriginal: string; decimalScale: number }[] }[] }
type Input = { lock: string; profileId: string; first: string; fixtures: unknown[] }

export default function Studio({ api }: { api: Api }) {
  const [lock, setLock] = useState('')
  const [name, setName] = useState('')
  const [first, setFirst] = useState('R')
  const [fixtures, setFixtures] = useState('')
  const [localError, setLocalError] = useState('')
  const preview = useMutation({
    mutationFn: async (input: Input) => {
      const parser = await api<Parser>(`/api/v1/studio/reference-profiles/${input.lock}`)
      return api<Preview>('/api/v1/studio/reference-preview', { body: {
        schemaVersion: '1.0', referenceProfileLockSha256: input.lock, fixtures: input.fixtures,
        draft: {
          schemaVersion: '1.0', profileId: input.profileId, certification: 'SIMULATOR_ONLY', transport: 'TCP_LOOPBACK',
          parser, fields: [{ position: 1, sourceField: input.first }, { position: 2, sourceField: input.first === 'R' ? 'L' : 'R' }],
        },
      } })
    },
  })
  const submitted = preview.data
  return <div className="split">
    <form className="panel section studio-form" onSubmit={event => {
      event.preventDefault()
      setLocalError('')
      preview.reset()
      const digest = lock.trim().toLowerCase()
      if (!/^[0-9a-f]{64}$/.test(digest) || !/^dc\.profile\.[a-z0-9][a-z0-9.-]*$/.test(name.trim())) {
        setLocalError('Enter an approved profile lock SHA-256 and a profile ID beginning with dc.profile.')
        return
      }
      try {
        const parsed: unknown = JSON.parse(fixtures)
        if (!Array.isArray(parsed) || parsed.length < 1 || parsed.length > 12 ||
          new TextEncoder().encode(fixtures).length > 12000) {
          setLocalError('Provide a JSON array of 1 to 12 synthetic fixtures, up to 12,000 bytes.')
          return
        }
        preview.mutate({ lock: digest, profileId: name.trim(), first, fixtures: parsed })
      } catch {
        setLocalError('Enter a valid JSON fixture array.')
      }
    }}>
      <h2>Reference profile draft</h2>
      <p>Use approved synthetic fixtures for this TCP loopback profile.</p>
      <TextField required label="Approved profile lock SHA-256" value={lock} onChange={event => setLock(event.target.value)}
        slotProps={{ htmlInput: { maxLength: 80, spellCheck: false } }} />
      <TextField required label="Draft profile ID" value={name} onChange={event => setName(event.target.value)}
        slotProps={{ htmlInput: { maxLength: 80, spellCheck: false } }} />
      <TextField select label="First observation" value={first} onChange={event => setFirst(event.target.value)}>
        <MenuItem value="R">Right source field R</MenuItem>
        <MenuItem value="L">Left source field L</MenuItem>
      </TextField>
      <TextField required multiline minRows={5} maxRows={12} label="Synthetic fixture JSON" value={fixtures}
        onChange={event => setFixtures(event.target.value)}
        slotProps={{ htmlInput: { maxLength: 12000, spellCheck: false } }} />
      {localError && <Alert severity="error">{localError}</Alert>}
      <div className="action-row"><Button variant="contained" type="submit" disabled={preview.isPending}>
        {preview.isPending ? 'Running fixtures…' : 'Run fixture preview'}
      </Button></div>
    </form>
    <section className="panel section">
      <h2>Fixture results</h2>
      {!submitted && !preview.error && <p>Run the preview to compare actual observations with expected outputs.</p>}
      {preview.error && <Alert severity="error">{preview.error.message}</Alert>}
      {submitted && <>
        <div className="status-heading"><span className="pill">{stateLabel(submitted.state)}</span>
          <span>{stateLabel(submitted.reasonCode)}</span></div>
        {submitted.draftSha256 && <dl className="details"><div><dt>Draft SHA-256</dt>
          <dd className="opaque">{submitted.draftSha256}</dd></div></dl>}
        {submitted.fixtures.map(fixture => <section className="delivery-record" key={fixture.fixtureId}>
          <div className="status-heading">
            <span className="pill">{fixture.matchesExpected ? 'Expected output' : 'Output differs'}</span>
            <span>{stateLabel(fixture.disposition)}</span>
          </div>
          <p className="opaque">{fixture.fixtureId}</p>
          {fixture.observations.length > 0 && <ul className="status-list">
            {fixture.observations.map(observation => <li key={observation.position}>
              <span>{stateLabel(observation.laterality)} · {observation.sourceField}</span>
              <strong>{observation.valueOriginal}</strong>
            </li>)}
          </ul>}
        </section>)}
      </>}
    </section>
  </div>
}
