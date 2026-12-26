import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { NoiseIkSession } from '@ds-harness-remote/crypto'
import WebSocket from 'ws'
import { createControlFrame, createRpcRequest, decodeMessage, encodeMessage, type RemoteMessage } from '@ds-harness-remote/protocol'
import { ClientSecureTransport } from '../src/client-secure-transport.js'
import type { ConnectionController } from '../src/connection-controller.js'
import { IdentityStore } from '../src/identity-store.js'
import { isAllowedLanPeerAddress, isLanOnlyAddress, normalizeLanDialHost, resolveLanListenAddress } from '../src/lan-address.js'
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
  const closeConnection = vi.fn(async (_id: string, _code?: string) => true)
  const logger = new SafeLogger({ debug() {}, info() {}, warn() {}, error() {} })
  const listener = new LanListener({ config: { enabled: true, listenAddress: '127.0.0.1', port: 0, ...(authorized ? { authorizedClient: { deviceId: client.deviceId, publicKey: client.publicKey } } : {}) }, identity: host, identities: hosts, connections: { accept: async (channel: LanPeerChannel) => { captured.push(channel) }, closeConnection } as unknown as ConnectionController, logger })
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
  return { host, client, hostPeer, hosts, captured, transport, trustClient, listener, address, closeConnection }
}

describe('LAN listener integration', () => {
  it('keeps an authenticated channel open after heartbeat responses', async () => {
    const f = await fixture()
    const transport = f.transport()
    await transport.connect()
    const secure = new ClientSecureTransport(transport, f.client, f.hostPeer)
    cleanup.push(() => secure.close())
    await secure.connect()
    const peer = f.captured[0]!
    const hostSocket = (peer as unknown as { options: { socket: WebSocket } }).options.socket
    const receivedPong = new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('heartbeat pong timed out')), 2_000)
      hostSocket.on('message', data => {
        const frame = JSON.parse(data.toString()) as { type: string }
        if (frame.type === 'pong') { clearTimeout(timeout); resolve() }
      })
    })
    hostSocket.send(JSON.stringify(createControlFrame('ping', { nonce: 'regression' })))
    await receivedPong
    const request = createRpcRequest('harness.transport.describe', {}, 'after-heartbeat')
    const received = new Promise<RemoteMessage>(resolve => peer.onMessage(resolve))
    await secure.send(encodeMessage(request))
    expect(await received).toEqual(request)
  })

  it('uses the same default port on host and client', async () => {
    const f = await fixture()
    let requestedPort = -1
    const listener = new LanListener({
      config: { enabled: true, listenAddress: '127.0.0.1' }, identity: f.host, identities: f.hosts,
      connections: {} as ConnectionController, logger: new SafeLogger({ debug() {}, info() {}, warn() {}, error() {} }),
      createServer: options => { requestedPort = options.port; throw new Error('probe only') },
    })
    await expect(listener.start()).rejects.toThrow('probe only')
    expect(requestedPort).toBe(8790)
    expect(lanGatewayBaseUrl({ enabled: true, hostAddress: '127.0.0.1' })).toBe(`http://127.0.0.1:${requestedPort}`)
  })

  it('fails cleanly if its TCP port is occupied', async () => {
    const f = await fixture()
    const dir = await mkdtemp(join(tmpdir(), 'lan-conflict-'))
    cleanup.push(() => rm(dir, { recursive: true, force: true }))
    const hostStore = new IdentityStore({ directory: join(dir, 'host'), role: 'host' })
    const host = await hostStore.loadOrCreate('host')
    const listener = new LanListener({ config: { enabled: true, listenAddress: '127.0.0.1', port: f.address.port }, identity: host, identities: hostStore, connections: {} as ConnectionController, logger: new SafeLogger({ debug() {}, info() {}, warn() {}, error() {} }) })
    cleanup.push(() => listener.stop())
    await expect(listener.start()).rejects.toMatchObject({ code: 'EADDRINUSE' })
    await expect(listener.start()).rejects.toThrow('LAN listener is stopped')
  })

  it('refuses restarting a stopped listener', async () => {
    const f = await fixture()
    await f.listener.stop()
    await expect(f.listener.start()).rejects.toThrow('LAN listener is stopped')
  })

  it('bounds concurrent sockets and frees capacity after disconnect', async () => {
    const f = await fixture()
    const sockets: WebSocket[] = []
    cleanup.push(async () => { for (const socket of sockets) socket.terminate() })
    const dial = async () => {
      const socket = new WebSocket(`ws://127.0.0.1:${f.address.port}`)
      sockets.push(socket)
      socket.on('error', () => undefined)
      await new Promise<void>((resolve, reject) => { socket.once('open', resolve); socket.once('error', reject) })
      return socket
    }
    for (let i = 0; i < 32; i++) await dial()
    const excess = await dial()
    await new Promise<void>(resolve => excess.once('close', () => resolve()))
    const first = sockets[0]!
    const closed = new Promise<void>(resolve => first.once('close', () => resolve()))
    first.terminate()
    await closed
    // Wait until the server processes the close before checking the freed slot.
    await new Promise(resolve => setTimeout(resolve, 30))
    const replacement = await dial()
    expect(replacement.readyState).toBe(WebSocket.OPEN)
  })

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

  it('times out an incomplete handshake even if the peer stays connected', async () => {
    const f = await fixture()
    const transport = f.transport()
    await transport.connect()
    await vi.waitFor(() => expect(f.hosts.trustedPeer(f.client.deviceId)).toBeUndefined())
    await new Promise<void>(resolve => setTimeout(resolve, 15_200))
    await expect(transport.send(new Uint8Array([1]))).rejects.toThrow()
    expect(f.captured).toHaveLength(0)
  }, 20_000)

  it('destroys an incomplete Noise session when the transport closes', async () => {
    const destroy = vi.spyOn(NoiseIkSession.prototype, 'destroy')
    try {
      const f = await fixture()
      const transport = f.transport()
      await transport.connect()
      await transport.close()
      await vi.waitFor(() => expect(destroy).toHaveBeenCalled(), { timeout: 2_000 })
      expect(f.hosts.trustedPeer(f.client.deviceId)).toBeUndefined()
    } finally {
      destroy.mockRestore()
    }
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

  it('removes the controller connection when a client disconnects', async () => {
    const f = await fixture()
    const transport = f.transport()
    await transport.connect()
    const secure = new ClientSecureTransport(transport, f.client, f.hostPeer)
    cleanup.push(() => secure.close())
    await secure.connect()
    const id = f.captured[0]!.security.connectionId
    await secure.close()
    await vi.waitFor(() => expect(f.closeConnection).toHaveBeenCalledWith(id, 'CONNECTION_CLOSED'))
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
  it('limits incoming peers according to the bound address', () => {
    expect(isAllowedLanPeerAddress('127.0.0.1', '127.0.0.1')).toBe(true)
    expect(isAllowedLanPeerAddress('::ffff:127.0.0.1', '127.0.0.1')).toBe(true)
    expect(isAllowedLanPeerAddress('100.64.1.2', '127.0.0.1')).toBe(false)
    expect(isAllowedLanPeerAddress('100.127.255.255', '100.64.0.1')).toBe(true)
    expect(isAllowedLanPeerAddress('100.64.0.2', '0.0.0.0')).toBe(false)
    expect(isAllowedLanPeerAddress('100.64.0.2', '100.128.0.1')).toBe(false)
    expect(isAllowedLanPeerAddress('::ffff:100.64.1.2', '100.64.0.1')).toBe(true)
    for (const remote of ['127.0.0.1', '10.0.0.2', '192.168.1.5', '100.128.0.1', '8.8.8.8', 'fd00::1']) {
      expect(isAllowedLanPeerAddress(remote, '100.64.0.1')).toBe(false)
    }
  })
  it('defaults listening to loopback and refuses hostnames and wildcard addresses', () => {
    expect(resolveLanListenAddress(undefined)).toBe('127.0.0.1')
    expect(resolveLanListenAddress('100.64.1.2')).toBe('100.64.1.2')
    for (const address of ['localhost', '0.0.0.0', '::', 'example.com', '8.8.8.8', '192.168.1.2', '10.0.0.2', 'fd00::1', '100.128.0.1']) {
      expect(() => resolveLanListenAddress(address)).toThrow()
    }
  })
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
