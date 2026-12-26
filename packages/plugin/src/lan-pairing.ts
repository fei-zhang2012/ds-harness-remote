import { createHmac, timingSafeEqual } from 'node:crypto'

/**
 * LAN-only pairing proof. A client that is not yet trusted presents
 * `proof = HMAC-SHA256(key = "lan-pairing" || pin, message = clientDeviceId || clientPublicKey)`.
 * The operator distributes the PIN out of band; a valid proof authorizes a
 * one-time local `trustPeer` on the Host. After trust, the proof is no longer
 * accepted or required.
 */
export function lanPairingProof(pin: string, clientDeviceId: string, clientPublicKey: string): string {
  if (pin.length < 6 || pin.length > 64) throw new Error('LAN pairing PIN must be 6-64 characters.')
  return createHmac('sha256', `lan-pairing:${pin}`)
    .update(`${clientDeviceId}\0${clientPublicKey}`)
    .digest('base64url')
}

export function verifyLanPairingProof(pin: string, clientDeviceId: string, clientPublicKey: string, proof: string): boolean {
  let expected: Buffer
  try {
    expected = Buffer.from(lanPairingProof(pin, clientDeviceId, clientPublicKey), 'base64url')
  } catch {
    return false
  }
  const actual = Buffer.from(proof, 'base64url')
  return actual.length === expected.length && timingSafeEqual(actual, expected)
}
