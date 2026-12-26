import { isIP } from 'node:net'
import { AdaptiveTransport } from '@ds-harness-remote/webrtc'
import { toBase64Url } from '@ds-harness-remote/protocol/base64url'
import type { LanOnlyConfig } from './config.js'
import type { HostIdentity, IdentityStore, TrustedPeer } from './identity-store.js'
import type { SafeLogger } from './logging.js'
import { ClientModeError, shortId } from './client-runtime-contract.js'
import { isLanOnlyAddress, normalizeLanDialHost } from './lan-address.js'

/** Default LAN-only listener port when the Host config does not pin one. */
export const LAN_DEFAULT_PORT = 8790

export function lanGatewayBaseUrl(config: LanOnlyConfig): string {
  const raw = config.hostAddress?.trim()
  if (raw === undefined || raw === '') {
    throw new ClientModeError('LAN_ADDRESS_REQUIRED', 'Configure the LAN Host address (lanOnly.hostAddress) before connecting.')
  }
  let host = raw
  let port = config.port ?? LAN_DEFAULT_PORT
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(host)
  if (scheme !== null) host = host.slice(scheme[0].length)
  const withoutPath = host.split('/')[0]!
  const ipv6 = /^\[[0-9a-fA-F:]+\](?::(\d+))?$/.exec(withoutPath)
  if (ipv6 !== null) {
    host = ipv6[0].startsWith('[') && ipv6[1] === undefined
      ? ipv6[0].slice(1, -1)
      : ipv6[0]
    if (ipv6[1] !== undefined) port = Number(ipv6[1])
  } else if (isIP(withoutPath) === 6) {
    host = withoutPath
  } else {
    const parts = withoutPath.split(':')
    if (parts.length > 1 && parts[1] !== '') {
      host = parts[0]!
      port = Number(parts[1])
    }
  }
  host = normalizeLanDialHost(host)
  // Do not resolve names: DNS can resolve or rebind to public addresses.
  // Literal addresses make the destination check independent of DNS state.
  if (isIP(host) === 0 || !isLanOnlyAddress(host)) {
    throw new ClientModeError('LAN_ADDRESS_REQUIRED', 'The LAN Host must be a private, Tailscale, or loopback IP literal.')
  }
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new ClientModeError('LAN_ADDRESS_REQUIRED', 'The LAN Host port is invalid.')
  }
  return `http://${isIP(host) === 6 ? `[${host}]` : host}:${port}`
}

/**
 * Resolve the pinned Host peer for a LAN-only connection. The Host public key
 * configured on the Client is the trust anchor: a stored peer whose key
 * differs is a hard mismatch, never a silent rotation.
 */
export async function ensureLanHostPeer(
  identities: IdentityStore,
  config: LanOnlyConfig,
  targetDeviceId: string,
  logger: SafeLogger,
): Promise<TrustedPeer> {
  const hostDeviceId = config.hostDeviceId?.trim() || targetDeviceId
  const hostPublicKey = config.hostPublicKey?.trim()
  const existing = identities.trustedPeer(hostDeviceId)
  if (existing !== undefined) {
    if (hostPublicKey !== undefined && existing.publicKey !== hostPublicKey) {
      throw new ClientModeError('PEER_IDENTITY_MISMATCH', 'The pinned LAN Host identity key does not match the stored peer.')
    }
    return existing
  }
  if (hostPublicKey === undefined || hostPublicKey === '') {
    throw new ClientModeError(
      'LAN_HOST_KEY_REQUIRED',
      'The LAN Host is not trusted yet; configure lanOnly.hostDeviceId and lanOnly.hostPublicKey (shown by the Host on startup).',
    )
  }
  const peer = await identities.trustPeer({
    deviceId: hostDeviceId,
    name: 'lan-host',
    platform: 'lan',
    publicKey: hostPublicKey,
    membershipId: 'lan-only',
  })
  logger.info('lan host pinned from config', { hostDeviceId: shortId(hostDeviceId) })
  return peer
}

/** AdaptiveTransport pointed directly at the LAN Host listener (forced Relay over the control socket). */
export function createLanAdaptiveTransport(options: {
  identity: HostIdentity
  target: TrustedPeer
  config: LanOnlyConfig
  signal?: AbortSignal
  onDisconnect?: (event: { reason: string }) => void
}): AdaptiveTransport {
  const { identity, target, config } = options
  return new AdaptiveTransport(`${lanGatewayBaseUrl(config)}/ws/v1/connect`, {
    role: 'client',
    capabilities: ['transport.relay', 'harness.api.v1'],
    preferredTransports: ['relay'],
    deviceId: identity.deviceId,
    // Carry only the public identity in the opaque hello field. First-time
    // authorization must be provisioned out of band, never via a static PIN.
    accessToken: lanAccessToken(identity, config.pairingPin),
    targetDeviceId: target.deviceId,
    forceRelay: true,
    signal: options.signal,
    onDisconnect: options.onDisconnect as never,
  })
}

const LAN_ACCESS_TOKEN_PREFIX = 'lan1.'

/** Client identity + optional pairing proof, encoded for the hello accessToken field. */
export function lanAccessToken(identity: HostIdentity, pairingPin?: string): string {
  if (pairingPin !== undefined) throw new Error('LAN PIN pairing is disabled; provision peer identities locally.')
  const body = JSON.stringify({
    v: 1,
    clientIdentityKey: identity.publicKey,
  })
  return LAN_ACCESS_TOKEN_PREFIX + toBase64Url(new TextEncoder().encode(body))
}
