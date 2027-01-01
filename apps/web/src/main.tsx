import React, { type CSSProperties, lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Alert, Box, Button, CircularProgress, CssBaseline, Stack, ThemeProvider, Typography, createTheme } from '@mui/material'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import AssignmentTurnedInOutlined from '@mui/icons-material/AssignmentTurnedInOutlined'
import AppsOutlined from '@mui/icons-material/AppsOutlined'
import ArrowOutwardOutlined from '@mui/icons-material/ArrowOutwardOutlined'
import DarkModeOutlined from '@mui/icons-material/DarkModeOutlined'
import GridViewOutlined from '@mui/icons-material/GridViewOutlined'
import LightModeOutlined from '@mui/icons-material/LightModeOutlined'
import LogoutOutlined from '@mui/icons-material/LogoutOutlined'
import ScienceOutlined from '@mui/icons-material/ScienceOutlined'
import LanOutlined from '@mui/icons-material/LanOutlined'
import RuleOutlined from '@mui/icons-material/RuleOutlined'
import type Keycloak from 'keycloak-js'
import { configure, scopes, type RuntimeConfig } from './auth'
import { createApi } from './api'
import tokens from '../../../design/tokens.json'
import './workspace.css'

const Overview = lazy(() => import('./pages/Overview'))
const Review = lazy(() => import('./pages/Review'))
const Delivery = lazy(() => import('./pages/Delivery'))
const DirectDelivery = lazy(() => import('./pages/DirectDelivery'))
const HisCapture = lazy(() => import('./pages/HisCapture'))
const CaptureReview = lazy(() => import('./pages/CaptureReview'))
const RelayStatus = lazy(() => import('./pages/RelayStatus'))
const Studio = lazy(() => import('./pages/Studio'))
const Catalog = lazy(() => import('./pages/Catalog'))

const views = [
  { key: 'operations', label: 'Operations', scope: 'ops:read', icon: GridViewOutlined },
  { key: 'review', label: 'Technical review', scope: 'technical:review', icon: RuleOutlined },
  { key: 'capture-review', label: 'Capture review', scope: 'technical:review', icon: AssignmentTurnedInOutlined },
  { key: 'his-capture', label: 'Reference HIS capture', scope: 'capture:request', icon: ScienceOutlined },
  { key: 'delivery', label: 'Delivery', scope: 'delivery:read', icon: ArrowOutwardOutlined },
  { key: 'direct-delivery', label: 'Direct HIS delivery', scope: 'delivery:read', icon: ArrowOutwardOutlined },
  { key: 'relay', label: 'Relay status', scope: 'relay:read', icon: LanOutlined },
  { key: 'studio', label: 'Integration Studio', scope: 'studio:preview', icon: ScienceOutlined },
  { key: 'catalog', label: 'Plugin catalog', scope: 'catalog:read', icon: AppsOutlined },
] as const
type View = typeof views[number]['key']
type Loaded = { auth: Keycloak; config: RuntimeConfig }

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 15_000, retry: false }, mutations: { retry: false } },
})

function Brand() {
  return <div className="brand"><span className="brand-mark" aria-hidden="true"><i /><i /></span>
    <span><strong>Device Connect</strong><small>Operations console</small></span></div>
}

function Workbench({ auth, config }: Loaded) {
  const availableScopes = scopes(auth)
  const available = views.filter(view => availableScopes.has(view.scope) && (view.key !== 'catalog' || config.catalog) && (view.key !== 'capture-review' || config.captureReview) && (view.key !== 'his-capture' || config.hisCapture) && (view.key !== 'studio' || config.studio) && (view.key !== 'direct-delivery' || config.directDeliveryStatus) && (view.key !== 'relay' || config.relayStatus))
  const [selected, setSelected] = useState<View | undefined>(() => {
    const initial = window.location.hash.slice(1)
    return available.find(view => view.key === initial)?.key ?? available[0]?.key
  })
  const heading = useRef<HTMLHeadingElement>(null)
  const api = useMemo(() => createApi(auth, config.facilityId), [auth, config.facilityId])
  const [mode, setMode] = useState<'light' | 'dark'>(() =>
    window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
  const palette = tokens[mode]
  const theme = useMemo(() => createTheme({
    palette: { mode, primary: { main: palette.accent }, background: { default: palette.canvas, paper: palette.surface },
      text: { primary: palette.text, secondary: palette.muted }, divider: palette.border },
    typography: { fontFamily: tokens.font, button: { textTransform: 'none', fontWeight: 650 } },
    shape: { borderRadius: tokens.radius },
    components: {
      MuiButton: { defaultProps: { disableElevation: true, disableRipple: true } },
      MuiAlert: { defaultProps: { variant: 'outlined' } },
      MuiTableCell: { styleOverrides: { root: { padding: '12px 16px' } } },
    },
  }), [mode, palette])
  const colors = Object.fromEntries(Object.entries(palette).map(([key, value]) => [`--dc-${key}`, value])) as CSSProperties
  const active = available.find(view => view.key === selected)
  const { iss, sub } = auth.tokenParsed ?? {}
  const hisCaptureScope = typeof iss === 'string' && iss && typeof sub === 'string' && sub
    ? JSON.stringify([iss, sub, config.facilityId ?? null]) : null
  const username = typeof auth.tokenParsed?.preferred_username === 'string' ? auth.tokenParsed.preferred_username : 'Operator'

  useEffect(() => {
    const onHashChange = () => {
      const key = window.location.hash.slice(1)
      const view = views.find(item => item.key === key)
      if (view) setSelected(view.key)
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [])
  useEffect(() => heading.current?.focus(), [selected])

  const logout = async () => {
    await queryClient.cancelQueries()
    queryClient.clear()
    await auth.logout({ redirectUri: window.location.origin + '/' })
  }

  return <ThemeProvider theme={theme}>
    <CssBaseline />
    <div className="workspace" data-theme={mode} style={colors}>
      <a className="skip-link" href="#workspace-content">Skip to content</a>
      <aside className="workspace-nav">
        <Brand />
        <nav aria-label="Workspace">
          {available.map(({ key, label, icon: Icon }) => <a key={key} href={`#${key}`}
            aria-current={active?.key === key ? 'page' : undefined} onClick={() => setSelected(key)}>
            <Icon fontSize="small" aria-hidden="true" /><span>{label}</span>
          </a>)}
        </nav>
        <div className="nav-footer"><span className="avatar" aria-hidden="true">{username.slice(0, 1).toUpperCase()}</span>
          <div><strong>{username}</strong><small>Signed in</small></div>
          <button aria-label="Sign out" onClick={() => void logout()}><LogoutOutlined fontSize="small" /></button>
        </div>
      </aside>
      <div className="workspace-main">
        <header className="workspace-topbar">
          <div><span>Workspace</span> <span className="crumb-slash" aria-hidden="true">/</span> <strong>{config.name}</strong></div>
          <button className="theme-button" aria-label={mode === 'light' ? 'Switch to dark theme' : 'Switch to light theme'}
            onClick={() => setMode(mode === 'light' ? 'dark' : 'light')}>
            {mode === 'light' ? <DarkModeOutlined fontSize="small" /> : <LightModeOutlined fontSize="small" />}
          </button>
        </header>
        <main id="workspace-content" className="workspace-content">
          <h1 tabIndex={-1} ref={heading}>{active?.label ?? 'Access unavailable'}</h1>
          {!active && <Alert severity="info">Your account has no grants for the available workspace views.</Alert>}
          <Suspense fallback={<Stack role="status" direction="row" spacing={2}><CircularProgress size={20} /> <span>Loading view</span></Stack>}>
            {active?.key === 'operations' && <Overview api={api} maxPendingAgeSeconds={config.maxPendingAgeSeconds}
              maxDeliveryAgeSeconds={config.maxDeliveryAgeSeconds} directDeliveryExpected={config.directDeliveryStatus} />}
            {active?.key === 'review' && <Review api={api} canApprove={availableScopes.has('technical:approve')} />}
            {active?.key === 'capture-review' && <CaptureReview api={api} canApprove={availableScopes.has('technical:approve')} />}
            {active?.key === 'his-capture' && <HisCapture key={hisCaptureScope} api={api} scope={hisCaptureScope}
              artifactPreview={config.hisCaptureArtifactPreview === true && availableScopes.has('artifact:read')} />}
            {active?.key === 'delivery' && <Delivery api={api} canRetry={availableScopes.has('delivery:retry')} />}
            {active?.key === 'direct-delivery' && <DirectDelivery api={api} />}
            {active?.key === 'relay' && <RelayStatus api={api} />}
            {active?.key === 'studio' && <Studio api={api} />}
            {active?.key === 'catalog' && <Catalog api={api} />}
          </Suspense>
        </main>
      </div>
    </div>
  </ThemeProvider>
}

function Entry() {
  const [loaded, setLoaded] = useState<Loaded | null>(null)
  const [isSignedIn, setSignedIn] = useState(false)
  const [error, setError] = useState(false)

  useEffect(() => {
    let disposed = false
    configure().then(value => {
      if (disposed) return
      value.auth.onAuthLogout = () => {
        queryClient.clear()
        setSignedIn(false)
      }
      setLoaded(value)
      setSignedIn(Boolean(value.auth.authenticated))
    }).catch(() => { if (!disposed) setError(true) })
    return () => { disposed = true }
  }, [])

  if (loaded && isSignedIn) return <Workbench {...loaded} />

  return <><CssBaseline /><main className="entry">
    <div className="entry-panel"><Brand /><Box component="section" className="entry-content">
      <Typography component="h1" variant="h4">Sign in to Device Connect</Typography>
      {error ? <Alert severity="error" action={<Button color="inherit" onClick={() => window.location.reload()}>Retry</Button>}>
        The console could not connect to its configured identity service.
      </Alert> : loaded ? <Button variant="contained" size="large"
        onClick={() => { void loaded.auth.login({ redirectUri: window.location.origin + '/' }).catch(() => setError(true)) }}>
        Sign in
      </Button> : <Stack direction="row" role="status" spacing={2}><CircularProgress size={20} /> <span>Connecting to identity service</span></Stack>}
    </Box></div>
  </main></>
}

createRoot(document.getElementById('root')!).render(<QueryClientProvider client={queryClient}><Entry /></QueryClientProvider>)
