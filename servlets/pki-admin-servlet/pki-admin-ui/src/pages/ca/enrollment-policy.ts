// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

export function newIdempotencyKey(
  random: Pick<Crypto, 'getRandomValues'> = globalThis.crypto,
): string {
  return Array.from(random.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('')
}

/**
 * The PEM label of a base64 encoded certificate or CSR: X.509 (DER, starting with a SEQUENCE)
 * or C509 (CBOR).
 */
export function pemLabel(base64: string, type: 'CERTIFICATE' | 'CERTIFICATE REQUEST'): string {
  const c509 = base64.trim() !== '' && atob(base64.trim().substring(0, 4)).charCodeAt(0) !== 0x30
  return c509 ? `C509 ${type}` : type
}

export function publicPem(base64: string, label: string): string {
  const body =
    base64
      .replace(/\s/g, '')
      .match(/.{1,64}/g)
      ?.join('\n') || ''
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`
}

export function enrollmentActions(
  status: string,
  purpose: string,
  hasCertificate: boolean,
): string[] {
  switch (status) {
    case 'PREPARED':
      return ['issue', 'cancel']
    case 'AWAITING_CERTIFICATE':
      return ['certificate', 'cancel']
    case 'CERTIFICATE_READY':
      return purpose === 'REGISTER_CA' ? ['register'] : []
    case 'FAILED':
      // no certificate: the issuance has failed
      if (!hasCertificate) return ['cancel']
      return purpose === 'REGISTER_CA' ? ['register'] : []
    case 'RESULT_UNKNOWN':
      return ['reconcile', 'certificate']
    case 'ISSUING':
    case 'REGISTERING':
      return ['reconcile']
    default:
      return []
  }
}
