import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { createRpcRequest, decodeMessage, encodeMessage, type RemoteMessage } from '@ds-harness-remote/protocol'
import { ClientSecureTransport } from '../src/client-secure-transport.js'
import type { ConnectionController } from '../src/connection-controller.js'
import { IdentityStore } from '../src/identity-store.js'
import { isLanOnlyAddress, normalizeLanDialHost } from '../src/lan-address.js'
import { LanListener, type LanPeerChannel } from '../src/lan-listener.js'
import { createLanAdaptiveTransport, lanGatewayBaseUrl } from '../src/lan-client.js'
import { SafeLogger } from '../src/logging.js'

const cleanup: Array<() => Promise<void>> = []
afterEach(async () => {
  for (const dispose of cleanup.splice(0).reverse()) await dispose()
})

async function fixture(authorized = true) {
  const dir = await mkdtemp(join(tmpdir(), 'lan-listener-test-'))
  cleanup.push(() => rm(dir, { recursive: true, force: true }))
  const hosts = new IdentityStore({ directory: join(dir, 'host'), role: 'host' })
  const clients = new IdentityStore({ directory: join(dir, 'client'), role: 'client' })
  const host = await hosts.loadOrCreate('host')
  const client = await clients.loadOrCreate('client')
  const hostPeer = await clients.trustPeer({ deviceId: host.deviceId, name: host.name, platform: 'lan', publicKey: host.publicKey, membershipId: 'lan-only' })
  const captured: LanPeerChannel[] = []
  const logger = new SafeLogger({ debug() {}, info() {}, warn() {}, error() {} })
  const listener = new LanListener({ config: { enabled: true, listenAddress: '127.0.0.1', port: 0, ...(authorized ? { authorizedClient: { deviceId: client.deviceId, publicKey: client.publicKey } } : {}) }, identity: host, identities: hosts, connections: { accept: async (channel: LanPeerChannel) => { captured.push(channel) } } as unknown as ConnectionController, logger })
  const address = await listener.start()
  cleanup.push(() => listener.stop())
  function transport(options: { target?: string; pin?: string } = {}) {
    const t = createLanAdaptiveTransport({
      identity: client,
      target: options.target === undefined ? hostPeer : { ...hostPeer, deviceId: options.target },
      config: {
        enabled: true,
        hostAddress: `127.0.0.1:${address.port}`,
        ...(options.pin === undefined ? {} : { pairingPin: options.pin }),
      },
    })
    cleanup.push(() => t.close())
    return t
  }
  async function trustClient(key = client.publicKey) {
    await hosts.trustPeer({ deviceId: client.deviceId, name: client.name, platform: 'lan', publicKey: key, membershipId: 'lan-only' })
  }
  return { host, client, hostPeer, hosts, captured, transport, trustClient, listener }
}

describe('LAN listener integration', () => {
  it('authenticates Noise and exchanges messages in both directions', async () => {
    const f = await fixture()
    await f.trustClient()
    const transport = f.transport()
    await transport.connect()
    const secure = new ClientSecureTransport(transport, f.client, f.hostPeer)
    cleanup.push(() => secure.close())
    await secure.connect()
    expect(f.captured).toHaveLength(1)
    const channel = f.captured[0]!
    expect(channel.peerIdentityKey).toBe(f.client.publicKey)
    expect(channel.security).toMatchObject({ protocol: 'Noise_IK_25519_ChaChaPoly_SHA256', membershipId: 'lan-only' })
    const request = createRpcRequest('harness.transport.describe', {}, 'client-message')
    const hostReceived = new Promise<RemoteMessage>(resolve => channel.onMessage(resolve))
    await secure.send(encodeMessage(request))
    expect(await hostReceived).toEqual(request)
    const response = createRpcRequest('harness.transport.describe', { direction: 'host' }, 'host-message')
    const clientReceived = new Promise<RemoteMessage>(resolve => secure.onMessage(data => resolve(decodeMessage(data))))
    await channel.send(response)
    expect(await clientReceived).toEqual(response)
  })

  it('persists an explicitly authorized client only after Noise authentication', async () => {
    const f = await fixture()
    const transport = f.transport()
    await transport.connect()
    expect(f.hosts.trustedPeer(f.client.deviceId)).toBeUndefined()
    const secure = new ClientSecureTransport(transport, f.client, f.hostPeer)
    cleanup.push(() => secure.close())
    await secure.connect()
    expect(f.hosts.trustedPeer(f.client.deviceId)).toMatchObject({ publicKey: f.client.publicKey })
  })

  it('does not trust an authorized public key without its private key', async () => {
    const f = await fixture()
    const transport = f.transport()
    await transport.connect()
    const forged = { ...f.client, privateKey: f.host.privateKey }
    const secure = new ClientSecureTransport(transport, forged, f.hostPeer)
    cleanup.push(() => secure.close())
    await expect(secure.connect()).rejects.toThrow()
    expect(f.hosts.trustedPeer(f.client.deviceId)).toBeUndefined()
    expect(f.captured).toHaveLength(0)
  })

  it('rejects unknown clients without persisting trust', async () => {
    const f = await fixture(false)
    await expect(f.transport().connect()).rejects.toMatchObject({ code: 'AUTH_REQUIRED' })
    expect(f.hosts.trustedPeer(f.client.deviceId)).toBeUndefined()
    expect(f.captured).toHaveLength(0)
  })

  it('closes an established channel when the listener stops', async () => {
    const f = await fixture()
    const transport = f.transport()
    await transport.connect()
    const secure = new ClientSecureTransport(transport, f.client, f.hostPeer)
    cleanup.push(() => secure.close())
    await secure.connect()
    expect(f.captured).toHaveLength(1)
    await f.listener.stop()
    await expect(f.captured[0]!.send(createRpcRequest('harness.transport.describe', {}, 'after-stop'))).rejects.toThrow()
  })

  it('rejects a previously trusted peer when local authorization is removed', async () => {
    const f = await fixture(false)
    await f.trustClient()
    await expect(f.transport().connect()).rejects.toMatchObject({ code: 'AUTH_REQUIRED' })
    expect(f.captured).toHaveLength(0)
  })

  it('refuses legacy PIN pairing before sending a proof', async () => {
    const f = await fixture()
    expect(() => f.transport({ pin: '123456' })).toThrow('LAN PIN pairing is disabled')
    expect(f.hosts.trustedPeer(f.client.deviceId)).toBeUndefined()
  })

  it('rejects a changed public key for a known client', async () => {
    const f = await fixture()
    await f.trustClient(f.host.publicKey)
    await expect(f.transport().connect()).rejects.toMatchObject({ code: 'PEER_IDENTITY_MISMATCH' })
    expect(f.captured).toHaveLength(0)
  })

  it('rejects a request for an unknown host', async () => {
    const f = await fixture()
    await expect(f.transport({ target: '019a0000-0000-7000-8000-000000000001' }).connect()).rejects.toMatchObject({ code: 'DEVICE_NOT_FOUND' })
    expect(f.captured).toHaveLength(0)
  })
})

describe('LAN addresses', () => {
  it.each(['8.8.8.8', 'example.com', 'localhost', '100.128.0.1', '2001:4860:4860::8888'])('rejects non-LAN dial target %s', hostAddress => {
    expect(() => lanGatewayBaseUrl({ enabled: true, hostAddress })).toThrow(/IP literal/)
  })
  it('formats IPv6 dial URLs with brackets', () => {
    expect(lanGatewayBaseUrl({ enabled: true, hostAddress: '[fd00::1]:8791' })).toBe('http://[fd00::1]:8791')
    expect(lanGatewayBaseUrl({ enabled: true, hostAddress: 'fd00::1' })).toBe('http://[fd00::1]:8790')
  })
  it.each(['192.168.1.1', '10.0.0.1', '100.64.0.1', '127.0.0.1', '::1', 'fd00::1', 'fc12::1', 'febf::1'])('accepts %s', address => {
    expect(isLanOnlyAddress(address)).toBe(true)
  })
  it.each(['8.8.8.8', '2001:4860:4860::8888', 'fec0::1', '100.128.0.1'])('rejects %s', address => {
    expect(isLanOnlyAddress(address)).toBe(false)
  })
  it.each([
    ['http://192.168.1.2:1234/path', '192.168.1.2'],
    ['LOCALHOST:1234', 'localhost'],
    ['ws://[fd00::1]:1234/ws', 'fd00::1'],
    ['[::1]', '::1'],
    ['::1', '::1'],
    ['::ffff:100.64.1.1', '::ffff:100.64.1.1'],
  ])('normalizes %s', (input, expected) => {
    expect(normalizeLanDialHost(input)).toBe(expected)
  })
})
