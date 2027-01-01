import Keycloak from 'keycloak-js'

export type RuntimeConfig = {
  authority: string
  realm: string
  clientId: string
  name: string
  facilityId?: string
  catalog?: boolean
  captureReview?: boolean
  hisCapture?: boolean
  hisCaptureArtifactPreview?: boolean
  studio?: boolean
  directDeliveryStatus?: boolean
  relayStatus?: boolean
  maxPendingAgeSeconds?: number
  maxDeliveryAgeSeconds?: number
}

export async function configure(): Promise<{ auth: Keycloak; config: RuntimeConfig }> {
  const response = await fetch('/runtime-config.json', { cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(8000) })
  if (!response.ok) throw new Error('Console configuration is unavailable.')
  const config = await response.json() as RuntimeConfig
  const authority = new URL(config.authority)
  if (authority.protocol !== 'https:' || authority.username || authority.password || authority.search || authority.hash ||
      !/^[A-Za-z0-9._-]{1,64}$/.test(config.realm) || !/^[A-Za-z0-9._-]{1,100}$/.test(config.clientId)) {
    throw new Error('Console identity configuration is invalid.')
  }
  if ([config.maxPendingAgeSeconds, config.maxDeliveryAgeSeconds].some(
    limit => limit !== undefined && (!Number.isSafeInteger(limit) || limit < 1 || limit > 86400)))
    throw new Error('Console alert configuration is invalid.')
  const auth = new Keycloak({ url: authority.href, realm: config.realm, clientId: config.clientId })
  await auth.init({ pkceMethod: 'S256', checkLoginIframe: false, responseMode: 'query' })
  return { auth, config }
}

export function scopes(auth: Keycloak): ReadonlySet<string> {
  const scopes = auth.tokenParsed?.scope
  return new Set(typeof scopes === 'string' ? scopes.split(' ').filter(Boolean) : [])
}
