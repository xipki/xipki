// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import type { Translate } from '../../i18n/catalog.ts'

export const MAX_CERTIFICATE_BYTES = 98304
const invalidCertificate = 'config.singleCertificate'
export type CertificateInputValue = string | { error: string }

// Read just the DER envelope. XiPKI performs the full X.509 parse on the server.
function derElement(bytes: Uint8Array, offset: number, tag: number, limit: number) {
  if (bytes[offset++] !== tag || offset >= limit) throw new Error(invalidCertificate)
  let length = bytes[offset++]
  if (length >= 128) {
    const count = length - 128
    if (!count || count > 3 || offset + count > limit || bytes[offset] === 0)
      throw new Error(invalidCertificate)
    length = 0
    for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++]
    if (length < 128) throw new Error(invalidCertificate)
  }
  if (offset + length > limit) throw new Error(invalidCertificate)
  return { start: offset, end: offset + length }
}

function signedBody(bytes: Uint8Array) {
  const certificate = derElement(bytes, 0, 0x30, bytes.length)
  const tbs = derElement(bytes, certificate.start, 0x30, certificate.end)
  const algorithm = derElement(bytes, tbs.end, 0x30, certificate.end)
  const signature = derElement(bytes, algorithm.end, 0x03, certificate.end)
  derElement(bytes, algorithm.start, 0x06, algorithm.end)
  if (
    certificate.end !== bytes.length ||
    signature.end !== certificate.end ||
    signature.end - signature.start < 2 ||
    bytes[signature.start] > 7
  )
    throw new Error(invalidCertificate)

  return tbs
}

export function isDerCsr(bytes: Uint8Array): boolean {
  try {
    const body = signedBody(bytes)
    const version = derElement(bytes, body.start, 0x02, body.end)
    if (version.end !== version.start + 1 || bytes[version.start] !== 0) return false
    const subject = derElement(bytes, version.end, 0x30, body.end)
    derElement(bytes, subject.end, 0x30, body.end)
    return true
  } catch {
    return false
  }
}

function checkDer(bytes: Uint8Array) {
  const tbs = signedBody(bytes)
  // A CSR has the same outer three elements. Check the mandatory TBSCertificate fields.
  let offset = tbs.start
  if (bytes[offset] === 0xa0) offset = derElement(bytes, offset, 0xa0, tbs.end).end
  offset = derElement(bytes, offset, 0x02, tbs.end).end // serialNumber
  // signature, issuer, validity, subject and subjectPublicKeyInfo are SEQUENCEs.
  for (let i = 0; i < 5; i++) offset = derElement(bytes, offset, 0x30, tbs.end).end
}

// C509 certificates have eleven top-level items. XiPKI parses the full certificate.
function isC509(bytes: Uint8Array) {
  return bytes[0] === 0x8b && bytes[1] === 2
}

function checkedBase64(bytes: Uint8Array): string {
  if (bytes.length > MAX_CERTIFICATE_BYTES) throw new Error('config.certificateSize')
  if (!isC509(bytes)) checkDer(bytes)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

export function certificateBase64(bytes: Uint8Array): string {
  if (bytes.length > MAX_CERTIFICATE_BYTES) throw new Error('config.certificateSize')
  if (bytes[0] === 0x30 || isC509(bytes)) return checkedBase64(bytes)
  const encoded = normalizeCertificate(new TextDecoder().decode(bytes))
  if (!encoded) throw new Error(invalidCertificate)
  return encoded
}

export function normalizeCertificate(text: string): string {
  if (text.length > MAX_CERTIFICATE_BYTES * 2) throw new Error('config.certificateSize')
  let content = text.trim()
  if (!content) return ''
  const label = content.startsWith('-----BEGIN C509 ') ? 'C509 CERTIFICATE' : 'CERTIFICATE'
  const begin = `-----BEGIN ${label}-----`
  const end = `-----END ${label}-----`
  if (content.startsWith(begin) && content.endsWith(end))
    content = content.slice(begin.length, -end.length)
  const encoded = content.replace(/\s/g, '')
  if (encoded.length > Math.ceil(MAX_CERTIFICATE_BYTES / 3) * 4)
    throw new Error('config.certificateSize')
  let binary
  try {
    binary = atob(encoded)
  } catch {
    throw new Error(invalidCertificate)
  }
  return checkedBase64(Uint8Array.from(binary, (char) => char.charCodeAt(0)))
}

export function certificateRule(t: Translate) {
  return {
    async validator(_rule: unknown, value?: CertificateInputValue) {
      if (!value) return
      if (typeof value !== 'string') throw new Error(t(value.error))
      try {
        normalizeCertificate(value)
      } catch (error) {
        throw new Error(t(error instanceof Error ? error.message : invalidCertificate))
      }
    },
  }
}
