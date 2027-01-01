import { useRef, useState } from 'react'
import { Alert, Button, TextField } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { Api } from '../api'
import { ApiError, stateLabel, timestamp } from '../api'

export const studioVersionsKey = ['studio-profile-versions']

export type StudioAuthority = { actorId: string; scopes: string[] }
type Proof = { draftSha256: string; fixtureSetSha256: string; previewSha256: string }
type Version = { versionId: string; profileId: string; state: string; draftSha256: string; createdAtUtc: string }
type Observation = { position: number; code: string; sourceField: string; laterality: string;
  valueOriginal: string; valueDecimal: string; decimalScale: number; unitOriginal: string | null }
type Fixture = { fixtureId: string; evidenceSha256: string; expectedDisposition: string; expectedObservations: Observation[] }
type FixtureRun = { fixtureId: string; evidenceSha256: string; disposition: string; observations: Observation[]; matchesExpected: boolean }
type Publication = { schemaVersion: '1.0'; state: 'PUBLISHED'; versionId: string; publicationId: string;
  publishedBy: string; manifestSha256: string; certificateSha256: string; publishedAtUtc: string;
  exactDraftLockBase64: string; exactManifestBase64: string; lockSignatureBase64: string; manifestSignatureBase64: string }
type Handoff = { schemaVersion: '1.0'; state: 'DEPLOYMENT_HANDOFF_RECORDED'; versionId: string;
  publicationId: string; manifestSha256: string; handoffId: string; expiresAtUtc: string }
type MutationResult = Publication | Handoff | { state: 'APPROVED' | 'REJECTED' }
type Detail = { fixtures: Fixture[]; preview: { reasonCode: string; fixtures: FixtureRun[] } | null; versionId: string; authoredBy: string; createdAtUtc: string; proof: Proof;
  review: { id: string; actor: string; approved: boolean; reasonCode: string; at: string } | null;
  publication: Publication | null }
type Action = { versionId: string; operation: 'review' | 'publish' | 'deployment-authorizations'; body: object; key: string }

export default function StudioRegistry({ api, authority }: { api: Api; authority: StudioAuthority }) {
  const cache = useQueryClient()
  const [selection, select] = useState<string>()
  const [reason, setReason] = useState('')
  const pending = useRef<Action | null>(null)
  const versions = useQuery({
    queryKey: studioVersionsKey,
    queryFn: ({ signal }) => api<{ versions: Version[] }>('/api/v1/studio/profile-versions?limit=30', { signal }),
  })
  const detail = useQuery({
    queryKey: ['studio-profile-version', selection], enabled: Boolean(selection),
    queryFn: ({ signal }) => api<Detail>(`/api/v1/studio/profile-versions/${selection}`, { signal }),
  })
  const write = useMutation({
    mutationFn: (action: Action) => api<MutationResult>(`/api/v1/studio/profile-versions/${action.versionId}/${action.operation}`,
      { body: action.body, idempotencyKey: action.key }),
    onSuccess: async (_, action) => {
      pending.current = null
      setReason('')
      await Promise.all([
        cache.invalidateQueries({ queryKey: studioVersionsKey }),
        cache.invalidateQueries({ queryKey: ['studio-profile-version', action.versionId] }),
      ])
    },
    onError: error => {
      if (error instanceof ApiError && error.status < 500 && error.status !== 429) pending.current = null
    },
  })
  const selected = detail.data
  const publication = selected?.publication
  const result = write.data
  const handoff = result?.state === 'DEPLOYMENT_HANDOFF_RECORDED' && result.versionId === selection &&
    result.publicationId === publication?.publicationId && result.manifestSha256 === publication.manifestSha256 ? result : undefined
  const reasonCode = reason.trim().toUpperCase()
  const validReason = /^[A-Z][A-Z0-9_]{0,63}$/.test(reasonCode)
  const canReview = selected && !selected.review && authority.actorId !== selected.authoredBy &&
    authority.scopes.includes('studio:review')
  const observed = new Map(selected?.preview?.fixtures.map(fixture => [fixture.fixtureId, fixture]))
  const fixturesMatch = selected?.preview?.reasonCode === 'FIXTURES_MATCH' && selected.fixtures.length > 0 &&
    observed.size === selected.fixtures.length && selected.fixtures.every(fixture => {
      const run = observed.get(fixture.fixtureId)
      return run?.matchesExpected === true && run.evidenceSha256 === fixture.evidenceSha256
    })
  const canPublish = selected?.review?.approved && !selected.publication && authority.actorId !== selected.authoredBy &&
    authority.actorId !== selected.review.actor && authority.scopes.includes('studio:publish')
  const canAuthorize = selected?.publication && authority.scopes.includes('studio:deploy') &&
    authority.actorId !== selected.authoredBy && authority.actorId !== selected.review?.actor &&
    authority.actorId !== selected.publication.publishedBy

  function submit(operation: Action['operation'], body: object) {
    if (!selected || write.isPending) return
    const prior = pending.current
    const key = prior?.versionId === selected.versionId && prior.operation === operation &&
      JSON.stringify(prior.body) === JSON.stringify(body) ? prior.key : crypto.randomUUID()
    const action = { operation, versionId: selected.versionId, body, key }
    pending.current = action
    write.mutate(action)
  }

  return <div className="split studio-registry">
    <section className="panel section">
      <h2>Saved profile versions</h2>
      {versions.isPending && <p role="status">Loading saved versions…</p>}
      {versions.error && <Alert severity="error">{versions.error.message}</Alert>}
      {versions.data?.versions.length === 0 && <p>No profile versions saved.</p>}
      <ul className="selector-list">{versions.data?.versions.map(version => <li key={version.versionId}>
        <button type="button" aria-pressed={selection === version.versionId} disabled={write.isPending}
          onClick={() => { select(version.versionId); write.reset(); setReason('') }}>
          <span><strong>{version.profileId}</strong><small>{timestamp(version.createdAtUtc)}</small></span>
          <span className="pill">{stateLabel(version.state)}</span>
        </button>
      </li>)}</ul>
    </section>
    <section className="panel section">
      <h2>Version evidence</h2>
      {!selection && <p>Select a saved profile version.</p>}
      {selection && detail.isPending && <p role="status">Loading version evidence…</p>}
      {detail.error && <Alert severity="error">{detail.error.message}</Alert>}
      {selected && <>
        <dl className="details">
          <div><dt>Version ID</dt><dd className="opaque">{selected.versionId}</dd></div>
          <div><dt>Saved</dt><dd>{timestamp(selected.createdAtUtc)}</dd></div>
          <div><dt>Draft SHA-256</dt><dd className="opaque">{selected.proof.draftSha256}</dd></div>
          <div><dt>Fixture set SHA-256</dt><dd className="opaque">{selected.proof.fixtureSetSha256}</dd></div>
          <div><dt>Preview SHA-256</dt><dd className="opaque">{selected.proof.previewSha256}</dd></div>
          {selected.review && <div><dt>Review decision</dt><dd>{selected.review.approved ? 'Approved' : 'Rejected'}
            {' · '}{stateLabel(selected.review.reasonCode)}</dd></div>}
          {selected.publication && <div><dt>Signed manifest SHA-256</dt><dd className="opaque">{selected.publication.manifestSha256}</dd></div>}
        </dl>
        <section aria-label="Saved fixture evidence">
          <h3>Saved fixture evidence</h3>
          {selected.fixtures.map(fixture => {
            const run = observed.get(fixture.fixtureId)
            const exact = run?.evidenceSha256 === fixture.evidenceSha256 ? run : undefined
            return <section className="delivery-record" key={fixture.fixtureId} aria-label={`Fixture ${fixture.fixtureId}`}>
              <div className="status-heading">
                <span className="pill">{exact ? exact.matchesExpected ? 'Fixture verified' : 'Fixture output differs' : 'Saved output unavailable'}</span>
              </div>
              <dl className="details">
                <div><dt>Fixture ID</dt><dd className="opaque">{fixture.fixtureId}</dd></div>
                <div><dt>Evidence SHA-256</dt><dd className="opaque">{fixture.evidenceSha256}</dd></div>
              </dl>
              <FixtureOutput label="Expected output" disposition={fixture.expectedDisposition} observations={fixture.expectedObservations} />
              {exact && <FixtureOutput label="Observed output" disposition={exact.disposition} observations={exact.observations} />}
            </section>
          })}
        </section>
        {canReview &&
          <TextField fullWidth label="Review reason code" value={reason}
            onChange={event => setReason(event.target.value)} slotProps={{ htmlInput: { maxLength: 64, spellCheck: false } }} />}
        <div className="action-row">
          {canReview && <>
            <Button color="error" variant="outlined" disabled={!validReason || write.isPending}
              onClick={() => submit('review', { schemaVersion: '1.0', proof: selected.proof, approve: false, reasonCode })}>Reject</Button>
            <Button variant="contained" disabled={!fixturesMatch || !validReason || write.isPending}
              onClick={() => {
                if (fixturesMatch) submit('review', { schemaVersion: '1.0', proof: selected.proof, approve: true, reasonCode })
              }}>Approve fixtures</Button>
          </>}
          {canPublish && selected.review && <Button variant="contained" disabled={write.isPending}
            onClick={() => submit('publish', { schemaVersion: '1.0', reviewId: selected.review!.id, proof: selected.proof })}>Sign and publish</Button>}
          {publication && publication.versionId === selection && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(publication.publicationId) &&
            <Button variant="outlined" onClick={() => downloadPublication(publication)}>Download signed publication</Button>}
          {canAuthorize && selected.publication && <Button variant="outlined" disabled={write.isPending || Boolean(handoff)}
            onClick={() => submit('deployment-authorizations', { schemaVersion: '1.0', publicationId: selected.publication!.publicationId,
              manifestSha256: selected.publication!.manifestSha256, draftSha256: selected.proof.draftSha256 })}>Authorize deployment handoff</Button>}
        </div>
      </>}
      {write.error && <Alert severity="error">{write.error.message}</Alert>}
      {write.data && <Alert severity="success">{stateLabel(write.data.state)}</Alert>}
      {handoff && <dl className="details" aria-label="Recorded deployment handoff">
        <div><dt>Handoff ID</dt><dd className="opaque">{handoff.handoffId}</dd></div>
        <div><dt>Handoff expires at (UTC)</dt><dd><time dateTime={handoff.expiresAtUtc}>{handoff.expiresAtUtc}</time></dd></div>
      </dl>}
    </section>
  </div>
}

function downloadPublication(publication: Publication) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(publication, null, 2) + '\n'], { type: 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = `device-connect-studio-publication-${publication.publicationId}.json`
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function FixtureOutput({ label, disposition, observations }: { label: string; disposition: string; observations: Observation[] }) {
  return <div role="group" aria-label={label}>
    <h4>{label}</h4>
    <p>{stateLabel(disposition)}</p>
    {observations.length === 0 ? <p>No observations</p> : <ul className="status-list">
      {observations.map((observation, index) => <li key={`${observation.position}-${index}`}>
        <span>{observation.position}. {stateLabel(observation.laterality)} · {observation.sourceField} · {observation.code}</span>
        <span><strong>{observation.valueOriginal}</strong> · scale {observation.decimalScale}
          {observation.unitOriginal && <> · {observation.unitOriginal}</>}
          {observation.valueDecimal !== observation.valueOriginal && <> · Decimal value {observation.valueDecimal}</>}
        </span>
      </li>)}
    </ul>}
  </div>
}
