import { randomInt } from 'node:crypto'
import {
  HELLO_TIMEOUT_MS,
  HEARTBEAT_DISCONNECT_MS,
  MAX_RELAY_FRAME_BYTES,
  PROTOCOL_VERSION,
  SequencedCiphertextReorderBuffer,
  SecureMessageCodec,
  connectRequestPayloadSchema,
  controlFrameTypes,
  createControlFrame,
  decodeMessage,
  encodeControlFrame,
  encodeMessage,
  helloPayloadSchema,
  pingPongPayloadSchema,
  relayPayloadSchema,
  secureHandshakePayloadSchema,
} from '@ds-harness-remote/protocol'
import type { RemoteMessage } from '@ds-harness-remote/protocol'
import { NoiseIkSession, createNoisePrologue } from '@ds-harness-remote/crypto'
import { fromBase64Url, toBase64Url } from '@ds-harness-remote/protocol/base64url'
import { SerialSend } from '@ds-harness-remote/webrtc'
import type { WebSocket, WebSocketServer } from 'ws'
import { WebSocketServer as WsServer } from 'ws'
import { z } from 'zod'
import type { LanOnlyConfig } from './config.js'
import type { AuthenticatedPeerChannel } from './types.js'
import type { HostIdentity, IdentityStore } from './identity-store.js'
import type { ConnectionController } from './connection-controller.js'
import type { SafeLogger } from './logging.js'
import { shortId } from './client-runtime-contract.js'
import { uuidV7 } from './ids.js'
import { isAllowedLanPeerAddress, LAN_DEFAULT_PORT, normalizeLanDialHost, resolveLanListenAddress } from './lan-address.js'

/**
 * LAN-only Host listener.
 *
 * Replaces the coordination Server for Tailscale/pure-LAN deployments. Speaks
 * the same `/ws/v1/connect` control frames as the Server gateway so the Client
 * side reuses `AdaptiveTransport` in forced-Relay mode, but terminates Noise
 * locally, assigns connection ids locally, and authorizes peers against the
 * Host's own trusted-peer store, provisioned locally out of band.
 *
 * Security invariants (see repo AGENTS.md):
 * - Binds only to loopback / RFC1918 / Tailscale 100.64/10 addresses.
 * - Drops sockets whose remote address is not a LAN-only address.
 * - Noise IK with prologue binding connectionId + both device ids; unknown
 *   peers are rejected unless their exact identity was trusted locally.
 */
export interface LanListenerOptions {
  config: LanOnlyConfig
  identity: HostIdentity
  identities: IdentityStore
  connections: ConnectionController
  logger: SafeLogger
  /** Injected in tests. */
  createServer?: (options: { port: number; host: string; maxPayload: number }) => WebSocketServer
}

const LAN_CAPABILITIES = ['transport.relay', 'harness.api.v1'] as const
const HEARTBEAT_INTERVAL_MS = 25_000
/** Bound unauthenticated resource consumption on the private listener. */
const MAX_LAN_SOCKETS = 32
const AUTHENTICATION_TIMEOUT_MS = 15_000
/** JSON/base64url envelope overhead above the binary Relay frame limit. */
const MAX_SOCKET_PAYLOAD_BYTES = MAX_RELAY_FRAME_BYTES * 2
const LAN_ACCESS_TOKEN_PREFIX = 'lan1.'

/** Body of the lan1. hello accessToken: the client's Noise identity key and an
 *  optional first-pairing proof. The wire schema treats accessToken as an
 *  opaque string, so this is the one channel that survives schema stripping. */
const lanAccessTokenBodySchema = z.object({
  v: z.literal(1),
  clientIdentityKey: z.string().min(1).max(4096),
  pairingProof: z.string().min(1).max(4096).optional(),
})

function decodeLanAccessToken(token: string): { clientIdentityKey: string; pairingProof?: string } {
  if (!token.startsWith(LAN_ACCESS_TOKEN_PREFIX)) throw new Error('missing LAN identity token')
  const decoded = fromBase64Url(token.slice(LAN_ACCESS_TOKEN_PREFIX.length))
  const parsed = lanAccessTokenBodySchema.parse(JSON.parse(new TextDecoder().decode(decoded)))
  return parsed
}

export class LanListener {
  private server?: WebSocketServer
  private readonly sockets = new Set<WebSocket>()
  private heartbeatTimer?: ReturnType<typeof setInterval>
  private stopped = false

  constructor(private readonly options: LanListenerOptions) {}

  get address(): string | undefined {
    return this.options.config.listenAddress
  }

  async start(): Promise<{ host: string; port: number }> {
    if (this.stopped) throw new Error('LAN listener is stopped')
    if (this.server !== undefined) throw new Error('LAN listener already started')
    const host = resolveLanListenAddress(this.options.config.listenAddress)
    const port = this.options.config.port ?? LAN_DEFAULT_PORT
    const create = this.options.createServer ?? ((opts) => new WsServer({
      host: opts.host,
      port: opts.port,
      maxPayload: opts.maxPayload,
      perMessageDeflate: false,
    }))
    this.server = create({ host, port, maxPayload: MAX_SOCKET_PAYLOAD_BYTES })
    this.server.on('connection', (socket, request) => this.onConnection(socket, request, host))
    this.server.on('error', error => {
      this.options.logger.error('lan listener error', { reason: String(error) })
    })
    this.heartbeatTimer = setInterval(() => this.sweepIdleSockets(), HEARTBEAT_INTERVAL_MS)
    this.heartbeatTimer.unref?.()
    const server = this.server
    try {
      await new Promise<void>((resolve, reject) => {
        const onError = (error: Error) => { server.off('listening', onListening); reject(error) }
        const onListening = () => { server.off('error', onError); resolve() }
        server.once('error', onError)
        server.once('listening', onListening)
      })
    } catch (error) {
      await this.stop()
      throw error
    }
    if (this.stopped) throw new Error('LAN listener stopped during startup')
    const address = server.address()
    if (address === null || typeof address === 'string') throw new Error('LAN listener did not bind a TCP address')
    this.options.logger.info('lan-only listener ready', {
      listen: `${address.address}:${address.port}`,
      deviceId: shortId(this.options.identity.deviceId),
    })
    return { host: address.address, port: address.port }
  }

  async stop(): Promise<void> {
    if (this.stopped) return
    this.stopped = true
    if (this.heartbeatTimer !== undefined) clearInterval(this.heartbeatTimer)
    for (const socket of this.sockets) socket.terminate()
    this.sockets.clear()
    const server = this.server
    this.server = undefined
    if (server !== undefined) {
      await new Promise<void>(resolve => server.close(() => resolve()))
    }
  }

  private sweepIdleSockets(): void {
    const now = Date.now()
    for (const socket of this.sockets) {
      const session = (socket as LanSocket).lanSession
      if (session === undefined) continue
      if (now - session.lastReceivedAt > HEARTBEAT_DISCONNECT_MS) {
        this.options.logger.warn('lan peer silent; closing socket', {
          peerDeviceId: session.clientDeviceId === undefined ? undefined : shortId(session.clientDeviceId),
        })
        socket.close(1001, 'heartbeat timeout')
        continue
      }
      if (socket.readyState === socket.OPEN && now - session.lastPingSentAt >= HEARTBEAT_INTERVAL_MS) {
        session.lastPingSentAt = now
        this.send(socket, 'ping', { nonce: randomPingNonce() })
      }
    }
  }

  private onConnection(socket: WebSocket, request: { socket: { remoteAddress?: string } }, listenAddress: string): void {
    if (this.stopped || this.sockets.size >= MAX_LAN_SOCKETS) {
      socket.terminate()
      return
    }
    const remote = normalizeRemoteAddress(request.socket.remoteAddress)
    if (remote === undefined || !isAllowedLanPeerAddress(remote, listenAddress)) {
      this.options.logger.warn('refusing non-LAN connection to lan-only listener', { remote: request.socket.remoteAddress })
      socket.terminate()
      return
    }
    const session: LanSession = {
      remote,
      lastReceivedAt: Date.now(),
      lastPingSentAt: 0,
      state: 'await-hello',
      clientDeviceId: undefined,
    }
    ;(socket as LanSocket).lanSession = session
    this.sockets.add(socket)
    session.helloTimer = setTimeout(() => {
      if (session.state === 'await-hello') socket.terminate()
    }, HELLO_TIMEOUT_MS)
    session.authTimer = setTimeout(() => {
      if (session.state !== 'established') socket.terminate()
    }, AUTHENTICATION_TIMEOUT_MS)
    session.authTimer.unref?.()
    socket.on('message', (data: Buffer | string) => this.onMessage(socket, session, data))
    socket.on('close', () => this.onSocketClosed(socket, session))
    socket.on('error', () => socket.close())
  }

  private onSocketClosed(socket: WebSocket, session: LanSession): void {
    clearTimeout(session.helloTimer)
    clearTimeout(session.authTimer)
    this.sockets.delete(socket)
    const channel = session.channel
    if (channel !== undefined) {
      session.channel = undefined
      channel.teardown()
      void this.options.connections.closeConnection(channel.security.connectionId, 'CONNECTION_CLOSED').catch(() => undefined)
    } else {
      // A socket can close after a Noise session is allocated but before a
      // channel takes ownership, including during an async trust write.
      session.noise?.destroy()
    }
    session.noise = undefined
  }

  private onMessage(socket: WebSocket, session: LanSession, data: Buffer | string): void {
    session.lastReceivedAt = Date.now()
    let frame: { type: string; payload?: unknown }
    try {
      const raw = typeof data === 'string' ? data : data.toString('utf8')
      const parsed: unknown = JSON.parse(raw)
      if (typeof parsed !== 'object' || parsed === null) throw new Error('frame is not an object')
      const type = (parsed as { type?: unknown }).type
      if (typeof type !== 'string' || !(controlFrameTypes as readonly string[]).includes(type)) throw new Error(`unknown frame type ${String(type)}`)
      frame = { type, payload: (parsed as { payload?: unknown }).payload }
    } catch (error) {
      socket.close(1008, `invalid control frame: ${(error as Error).message?.slice(0, 80) ?? 'unparseable'}`)
      return
    }
    try {
      this.dispatchFrame(socket, session, frame.type, frame.payload)
    } catch (error) {
      this.options.logger.warn('lan control frame rejected', {
        state: session.state,
        type: frame.type,
        remote: session.remote,
        reason: (error as Error).message,
      })
      socket.close(1008, 'control frame rejected')
    }
  }

  private send(socket: WebSocket, type: Parameters<typeof createControlFrame>[0], payload: unknown): void {
    if (socket.readyState !== socket.OPEN) return
    socket.send(JSON.stringify(createControlFrame(type, payload)))
  }

  private dispatchFrame(socket: WebSocket, session: LanSession, type: string, payload: unknown): void {
    if (session.state === 'await-hello') {
      if (type !== 'hello') throw new Error(`expected hello, got ${type}`)
      this.handleHello(socket, session, helloPayloadSchema.parse(payload))
      return
    }
    if (type === 'ping') {
      this.send(socket, 'pong', pingPongPayloadSchema.parse(payload))
      return
    }
    if (type === 'pong') {
      pingPongPayloadSchema.parse(payload)
      return
    }
    if (type === 'connection.lease.request') {
      // No recovery ticket is ever issued in LAN-only mode, so the Client's
      // ControlLease never starts; ack defensively in case that changes.
      const body = payload as { connectionId?: string; requestId?: string; ticket?: string }
      if (body.connectionId !== undefined && body.requestId !== undefined && body.ticket !== undefined) {
        this.send(socket, 'connection.lease.ack', { ...body, leaseMs: 300_000 })
      }
      return
    }
    if (session.state === 'await-connect') {
      if (type !== 'connect.request') throw new Error(`expected connect.request, got ${type}`)
      void this.handleConnectRequest(socket, session, connectRequestPayloadSchema.parse(payload)).catch(error => {
        this.options.logger.warn('lan connect request rejected', {
          remote: session.remote,
          reason: (error as Error).message,
        })
        this.send(socket, 'connect.rejected', {
          connectionId: session.connectionId ?? 'pending',
          code: (error as { code?: string }).code ?? 'CONNECTION_FAILED',
          message: 'The LAN Host rejected the connection request.',
        })
      })
      return
    }
    if (session.state === 'await-handshake') {
      // The Client announces its selected data plane before the Noise
      // handshake; LAN-only always stays on the control socket.
      if (type === 'transport.selected') return
      if (type !== 'secure.handshake') throw new Error(`expected secure.handshake, got ${type}`)
      session.state = 'authorizing'
      void this.handleHandshake(socket, session, secureHandshakePayloadSchema.parse(payload)).catch(() => {
        socket.close(1008, 'secure handshake rejected')
      })
      return
    }
    if (session.state === 'established') {
      if (type !== 'relay') throw new Error(`expected relay, got ${type}`)
      const body = relayPayloadSchema.parse(payload)
      if (body.connectionId !== session.connectionId || body.targetDeviceId !== this.options.identity.deviceId) {
        throw new Error('relay frame does not match this connection')
      }
      session.channel?.handleRelay(body.counter, body.ciphertext)
      return
    }
    throw new Error(`unexpected frame ${type} in state ${session.state}`)
  }

  private handleHello(socket: WebSocket, session: LanSession, payload: z.infer<typeof helloPayloadSchema>): void {
    if (payload.role !== 'client') throw new Error('LAN listener only accepts client roles')
    if (!payload.protocols.includes(PROTOCOL_VERSION)) throw new Error('unsupported protocol version')
    if (!payload.capabilities.includes('harness.api.v1')) throw new Error('client does not support the harness API capability')
    session.clientDeviceId = payload.deviceId
    const auth = decodeLanAccessToken(payload.accessToken)
    session.peerIdentityKey = auth.clientIdentityKey
    session.pairingProof = auth.pairingProof
    session.state = 'await-connect'
    this.send(socket, 'hello.ack', {
      protocol: PROTOCOL_VERSION,
      serverVersion: 'ds-harness-remote/lan-only',
      connectionSessionId: uuidV7(),
      heartbeatIntervalMs: HEARTBEAT_INTERVAL_MS,
      maxControlFrameBytes: Math.min(64 * 1024, MAX_RELAY_FRAME_BYTES),
      maxRelayFrameBytes: MAX_RELAY_FRAME_BYTES,
      capabilities: [...LAN_CAPABILITIES],
      webrtcEnabled: false,
    })
  }

  private async handleConnectRequest(
    socket: WebSocket,
    session: LanSession,
    payload: z.infer<typeof connectRequestPayloadSchema>,
  ): Promise<void> {
    const clientDeviceId = session.clientDeviceId
    if (clientDeviceId === undefined) throw new Error('missing client identity')
    const clientIdentityKey = session.peerIdentityKey
    if (clientIdentityKey === undefined) throw new Error('missing client identity key')
    if (payload.hostDeviceId !== this.options.identity.deviceId) {
      const error = new Error('unknown host device id') as Error & { code?: string }
      error.code = 'DEVICE_NOT_FOUND'
      throw error
    }
    if (socket.readyState !== socket.OPEN) return
    const authorized = this.options.config.authorizedClient
    if (authorized === undefined || authorized.deviceId !== clientDeviceId || authorized.publicKey !== clientIdentityKey) {
      const error = new Error('peer is not explicitly authorized by LAN configuration') as Error & { code?: string }
      error.code = 'AUTH_REQUIRED'
      throw error
    }
    const known = this.options.identities.trustedPeer(clientDeviceId)
    if (known !== undefined) {
      if (known.publicKey !== clientIdentityKey) {
        const error = new Error('peer identity key changed') as Error & { code?: string }
        error.code = 'PEER_IDENTITY_MISMATCH'
        throw error
      }
    }
    const connectionId = uuidV7()
    session.connectionId = connectionId
    session.noise = new NoiseIkSession({
      role: 'responder',
      localPrivateKey: this.options.identity.privateKey,
      localPublicKey: this.options.identity.publicKey,
      remotePublicKey: clientIdentityKey,
      prologue: createNoisePrologue(connectionId, this.options.identity.deviceId, clientDeviceId),
    })
    session.state = 'await-handshake'
    this.send(socket, 'connect.accepted', { connectionId, parallelConnections: false })
  }

  private async handleHandshake(socket: WebSocket, session: LanSession, payload: z.infer<typeof secureHandshakePayloadSchema>): Promise<void> {
    const noise = session.noise
    const connectionId = session.connectionId
    const clientDeviceId = session.clientDeviceId
    if (noise === undefined || connectionId === undefined || clientDeviceId === undefined) throw new Error('handshake state missing')
    if (payload.connectionId !== connectionId || payload.targetDeviceId !== this.options.identity.deviceId) {
      throw new Error('handshake does not match this connection')
    }
    if (payload.step !== 1) throw new Error(`unexpected handshake step ${payload.step}`)
    noise.readHandshake(fromBase64Url(payload.data))
    const response = noise.writeHandshake()
    if (!noise.complete) throw new Error('Noise handshake did not complete')
    const peerKey = session.peerIdentityKey!
    if (socket.readyState !== socket.OPEN || this.stopped) throw new Error('connection closed')
    const existing = this.options.identities.trustedPeer(clientDeviceId)
    if (existing !== undefined && existing.publicKey !== peerKey) throw new Error('peer identity key changed')
    if (existing === undefined) {
      await this.options.identities.trustPeer({ deviceId: clientDeviceId, name: `lan-peer-${shortId(clientDeviceId)}`, platform: 'lan', publicKey: peerKey, membershipId: 'lan-only' })
    }
    if (socket.readyState !== socket.OPEN || this.stopped) throw new Error('connection closed')
    this.send(socket, 'secure.handshake', {
      connectionId,
      targetDeviceId: clientDeviceId,
      step: 2,
      data: Buffer.from(response).toString('base64url'),
    })
    const channel = new LanPeerChannel({
      connectionId,
      membershipId: 'lan-only',
      peerDeviceId: clientDeviceId,
      peerIdentityKey: session.peerIdentityKey!,
      socket,
      noise,
      limits: { maxControlFrameBytes: 64 * 1024, maxRelayFrameBytes: MAX_RELAY_FRAME_BYTES },
      logger: this.options.logger,
    })
    session.channel = channel
    session.state = 'established'
    clearTimeout(session.authTimer)
    void this.options.connections.accept(channel).then(() => {
      // Socket closure can race with queued controller acceptance.
      if (socket.readyState !== socket.OPEN || this.stopped) {
        return this.options.connections.closeConnection(connectionId, 'CONNECTION_CLOSED')
      }
    }).catch(() => { void channel.close('CONNECTION_CLOSED') })
  }
}

type LanSocket = WebSocket & { lanSession?: LanSession }

interface LanSession {
  remote: string
  lastReceivedAt: number
  lastPingSentAt: number
  state: 'await-hello' | 'await-connect' | 'await-handshake' | 'authorizing' | 'established'
  clientDeviceId?: string
  peerIdentityKey?: string
  pairingProof?: string
  connectionId?: string
  noise?: NoiseIkSession
  channel?: LanPeerChannel
  helloTimer?: ReturnType<typeof setTimeout>
  authTimer?: ReturnType<typeof setTimeout>
}

function randomPingNonce(): string {
  return randomInt(1, Number.MAX_SAFE_INTEGER).toString(36)
}

function normalizeRemoteAddress(remote: string | undefined): string | undefined {
  if (remote === undefined) return undefined
  const host = normalizeLanDialHost(remote)
  return host.startsWith('::ffff:') ? host.slice('::ffff:'.length) : host
}

interface LanPeerChannelOptions {
  connectionId: string
  membershipId: string
  peerDeviceId: string
  peerIdentityKey: string
  socket: WebSocket
  noise: NoiseIkSession
  limits: { maxControlFrameBytes: number; maxRelayFrameBytes: number }
  logger: SafeLogger
}

/** Authenticated Relay-mode channel over a single LAN control socket. */
export class LanPeerChannel implements AuthenticatedPeerChannel {
  readonly security: AuthenticatedPeerChannel['security']
  readonly peerDeviceId: string
  readonly peerIdentityKey: string
  readonly mode = 'Relay' as const
  maxSecureMessageBytes = 4 * 1024 * 1024

  private readonly incoming = new SecureMessageCodec()
  private readonly outgoing = new SecureMessageCodec()
  private readonly reorder = new SequencedCiphertextReorderBuffer({
    onGapTimeout: missing => {
      this.options.logger.warn('lan ciphertext gap timeout; closing channel', {
        peerDeviceId: shortId(this.peerDeviceId),
        missingCounter: missing,
      })
      void this.close('SECURE_CHANNEL_FAILED')
    },
  })
  private readonly sends = new SerialSend()
  private readonly handlers = new Set<(message: RemoteMessage) => void>()
  private readonly onSocketClose: () => void
  private outgoingCounter = 0
  private inboundCounter = -1
  private closed = false

  constructor(private readonly options: LanPeerChannelOptions) {
    this.security = {
      protocol: 'Noise_IK_25519_ChaChaPoly_SHA256',
      connectionId: options.connectionId,
      membershipId: options.membershipId,
    }
    this.peerDeviceId = options.peerDeviceId
    this.peerIdentityKey = options.peerIdentityKey
    this.onSocketClose = () => this.teardown()
    options.socket.on('close', this.onSocketClose)
  }

  send(message: RemoteMessage): Promise<void> {
    return this.sendEncoded(message, encodeMessage(message))
  }

  sendEncoded(_message: RemoteMessage, encoded: Uint8Array): Promise<void> {
    if (encoded.byteLength > this.outgoing.maxMessageBytes) return Promise.reject(new Error('Secure message exceeds the reassembly limit.'))
    if (this.closed) return Promise.reject(new Error('peer channel is closed'))
    const { socket, noise } = this.options
    return this.sends.run(encoded.byteLength, async () => {
      if (this.closed) throw new Error('peer channel is closed')
      for (const fragment of this.outgoing.encode(encoded)) {
        const ciphertext = noise.encrypt(fragment)
        this.outgoingCounter += 1
        if (socket.readyState !== socket.OPEN) throw new Error('peer socket is closed')
        socket.send(encodeControlFrame(createControlFrame('relay', {
          connectionId: this.security.connectionId,
          targetDeviceId: this.peerDeviceId,
          counter: this.outgoingCounter,
          ciphertext: toBase64Url(ciphertext),
        }), this.options.limits))
      }
    })
  }

  onMessage(handler: (message: RemoteMessage) => void): () => void {
    this.handlers.add(handler)
    return () => this.handlers.delete(handler)
  }

  private dispatchInbound(plaintext: Uint8Array): void {
    const assembled = this.incoming.decode(plaintext)
    if (assembled !== undefined) {
      const message = decodeMessage(assembled)
      for (const handler of this.handlers) handler(message)
    }
  }

  handleRelay(counter: number, ciphertext: string): void {
    if (this.closed) return
    try {
      this.reorder.push(counter, this.inboundCounter, fromBase64Url(ciphertext))
      for (let frame = this.reorder.takeNext(this.inboundCounter + 1); frame !== undefined; frame = this.reorder.takeNext(this.inboundCounter + 1)) {
        this.inboundCounter += 1
        this.dispatchInbound(this.options.noise.decrypt(frame))
      }
    } catch (error) {
      this.options.logger.warn('lan secure frame rejected; closing channel', {
        peerDeviceId: shortId(this.peerDeviceId),
        reason: (error as Error).message,
      })
      void this.close('SECURE_CHANNEL_FAILED')
    }
  }

  enableLargeSecureMessages(): void {
    this.incoming.enableLargeMessages()
    this.outgoing.enableLargeMessages()
    this.maxSecureMessageBytes = this.outgoing.maxMessageBytes
  }

  async close(_code?: string): Promise<void> {
    if (this.closed) return
    this.teardown()
    this.options.socket.close(1000)
  }

  teardown(): void {
    if (this.closed) return
    this.closed = true
    this.options.socket.off('close', this.onSocketClose)
    this.handlers.clear()
    this.reorder.clear()
    this.incoming.reset()
    this.outgoing.reset()
    this.options.noise.destroy()
  }
}
