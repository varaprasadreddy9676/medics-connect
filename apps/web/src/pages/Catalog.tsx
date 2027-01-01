import { useRef, useState } from 'react'
import { Alert, Button, CircularProgress, TextField } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import type { Api } from '../api'
import { stateLabel, timestamp } from '../api'

type Package = { packageId: string; version: string; role: string; publisherId: string; platform: string;
  sdkMajor: number; sdkMinor: number; minHost: string; maxHostExclusive: string; archiveSha256: string;
  manifestSha256: string; license: string; certification: string; state: string; publishedAtUtc: string | null;
  dependencies: { packageId: string; version: string; platform: string; archiveSha256: string }[] }
type Page = { items: Package[]; nextCursor: string | null }

export default function Catalog({ api }: { api: Api }) {
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('')
  const [cursor, setCursor] = useState<string>()
  const [selected, setSelected] = useState<Package>()
  const history = useRef<(string | undefined)[]>([])
  const packages = useQuery({
    queryKey: ['plugin-catalog', filter, cursor],
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({ limit: '25' })
      if (filter) params.set('q', filter)
      if (cursor) params.set('after', cursor)
      return api<Page>(`/api/v3/catalog/packages?${params}`, { signal })
    },
  })
  const detail = useQuery({
    queryKey: ['catalog-package', selected?.packageId, selected?.version, selected?.platform],
    enabled: Boolean(selected),
    queryFn: ({ signal }) => {
      const item = selected!
      return api<Package>(`/api/v3/catalog/packages/${encodeURIComponent(item.packageId)}/${encodeURIComponent(item.version)}?platform=${encodeURIComponent(item.platform)}`, { signal })
    },
  })
  const item = detail.data
  return <>
    <form className="search-form" onSubmit={event => {
      event.preventDefault()
      history.current = []
      setCursor(undefined)
      setSelected(undefined)
      setFilter(query.trim())
    }}>
      <TextField label="Search plugin packages" size="small" fullWidth value={query}
        onChange={event => setQuery(event.target.value)} slotProps={{ htmlInput: { maxLength: 64 } }} />
      <Button variant="contained" type="submit">Search</Button>
    </form>
    <div className="split">
      <section className="panel section">
        <h2>Published packages</h2>
        {packages.isPending && <div className="loading" role="status"><CircularProgress size={20} /> Loading packages</div>}
        {packages.error && <Alert severity="error" action={<Button onClick={() => void packages.refetch()}>Retry</Button>}>{packages.error.message}</Alert>}
        {packages.data?.items.length === 0 && <p>No packages match this search.</p>}
        <ul className="selector-list">
          {packages.data?.items.map(entry => <li key={`${entry.packageId}/${entry.version}/${entry.platform}`}>
            <button type="button" aria-pressed={entry.archiveSha256 === selected?.archiveSha256}
              onClick={() => setSelected(entry)}>
              <span><strong>{entry.packageId}</strong><small>{entry.version} · {entry.platform}</small></span>
              <span className="pill">{stateLabel(entry.role)}</span>
            </button>
          </li>)}
        </ul>
        <div className="pagination">
          <Button disabled={history.current.length === 0} onClick={() => setCursor(history.current.pop())}>Previous</Button>
          <Button disabled={!packages.data?.nextCursor} onClick={() => {
            if (packages.data?.nextCursor) {
              history.current.push(cursor)
              setCursor(packages.data.nextCursor)
            }
          }}>Next</Button>
        </div>
      </section>
      <section className="panel section" aria-label="Plugin package details">
        <h2>{item?.packageId ?? 'Package details'}</h2>
        {!selected && <p>Select a package to see its compatibility and published evidence.</p>}
        {selected && detail.isPending && <div className="loading" role="status"><CircularProgress size={20} /> Loading metadata</div>}
        {selected && detail.error && <Alert severity="error">{detail.error.message}</Alert>}
        {item && <>
          <div className="status-heading"><span className="pill">{stateLabel(item.state)}</span><span>{item.version} · {item.platform}</span></div>
          <dl className="details">
            <div><dt>Publisher</dt><dd>{item.publisherId}</dd></div>
            <div><dt>Certification</dt><dd>{stateLabel(item.certification)}</dd></div>
            <div><dt>Supported SDK</dt><dd>{item.sdkMajor}.{item.sdkMinor}</dd></div>
            <div><dt>Host version</dt><dd>{item.minHost} to below {item.maxHostExclusive}</dd></div>
            <div><dt>License</dt><dd>{item.license}</dd></div>
            <div><dt>Published</dt><dd>{timestamp(item.publishedAtUtc)}</dd></div>
            <div><dt>Archive SHA-256</dt><dd className="opaque">{item.archiveSha256}</dd></div>
            <div><dt>Manifest SHA-256</dt><dd className="opaque">{item.manifestSha256}</dd></div>
          </dl>
          {item.dependencies.length > 0 && <>
            <h3>Exact dependencies</h3>
            <ul className="status-list">{item.dependencies.map(entry => <li key={entry.archiveSha256}>
              <span>{entry.packageId}</span><span>{entry.version} · {entry.platform}</span>
            </li>)}</ul>
          </>}
        </>}
      </section>
    </div>
  </>
}
