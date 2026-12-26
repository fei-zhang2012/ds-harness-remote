import { isIP } from 'node:net'
import { networkInterfaces } from 'node:os'

/**
 * LAN-only listeners and dial targets are restricted to addresses that cannot
 * be reached from the public Internet. Tailscale (CGNAT 100.64.0.0/10),
 * RFC1918 private ranges, loopback and IPv6 ULA/link-local qualify; anything
 * else is fail-closed.
 */

function ipv4InLanRange(address: string): boolean {
  const match = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(address)
  if (match === null) return false
  const [a, b] = [Number(match[1]), Number(match[2])]
  if (a === 127) return true // loopback
  if (a === 10) return true // RFC1918 10/8
  if (a === 172 && b >= 16 && b <= 31) return true // RFC1918 172.16/12
  if (a === 192 && b === 168) return true // RFC1918 192.168/16
  if (a === 100 && b >= 64 && b <= 127) return true // Tailscale / CGNAT 100.64/10
  return false
}

export function isLanOnlyAddress(address: string): boolean {
  const host = address.trim()
  if (host === '') return false
  if (host === 'localhost' || host === '::1' || host.toLowerCase() === 'ip6-localhost') return true
  const version = isIP(host)
  if (version === 4) return ipv4InLanRange(host)
  if (version === 6) {
    const lower = host.toLowerCase()
    const first = Number.parseInt(lower.split(':')[0] || '0', 16)
    return (first & 0xffc0) === 0xfe80 // fe80::/10 link-local
      || (first & 0xfe00) === 0xfc00 // fc00::/7 ULA
  }
  return false
}

/** Normalize a dial target: strip scheme/port, lowercase hostnames. */
export function normalizeLanDialHost(value: string): string {
  let host = value.trim()
  if (host === '') throw new Error('LAN Host address must not be empty.')
  if (isIP(host) !== 0) return host.toLowerCase()
  const scheme = /^[a-z][a-z0-9+.-]*:\/\//i.exec(host)
  if (scheme !== null) host = host.slice(scheme[0].length)
  host = host.split('/')[0]!
  const ipv6 = /^\[[0-9a-fA-F:]+\]/.exec(host)
  if (ipv6 !== null) return ipv6[0].slice(1, -1).toLowerCase()
  const first = host.split(':')[0]!
  if (first === '') throw new Error('LAN Host address must not be empty.')
  return first.toLowerCase()
}

/**
 * Resolve the host address to bind. An explicitly configured LAN address wins;
 * otherwise prefer a Tailscale (100.64/10) interface address, then the first
 * other RFC1918 address. Fail-closed: no public bind, no 0.0.0.0 fallback.
 */
export function resolveLanListenAddress(configured: string | undefined): string {
  if (configured !== undefined && configured.trim() !== '') {
    const host = configured.trim()
    if (!isLanOnlyAddress(host)) {
      throw new Error(`LAN-only listen address "${host}" is not a private or Tailscale address; refusing to listen.`)
    }
    return host
  }
  const candidates: string[] = []
  for (const infos of Object.values(networkInterfaces())) {
    for (const info of infos ?? []) {
      if (info.internal) continue
      const address = info.family === 'IPv6' ? normalizeLanDialHost(info.address) : info.address
      if (isLanOnlyAddress(address)) candidates.push(address)
    }
  }
  candidates.sort((a, b) => {
    const tailscale = (v: string) => (v.startsWith('100.') ? 0 : 1)
    return tailscale(a) - tailscale(b) || a.localeCompare(b)
  })
  const selected = candidates[0]
  if (selected === undefined) {
    throw new Error('LAN-only mode found no Tailscale or private network interface to listen on.')
  }
  return selected
}
