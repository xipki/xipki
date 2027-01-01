// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import type { Translate } from '../i18n/catalog.ts'
import { isDerCsr } from './configuration/certificate-input.ts'

export type CsrValue = File | string
const maxBytes = 2 * 1024 * 1024
const pemRequest =
  /^-----BEGIN ((?:C509 |NEW )?CERTIFICATE REQUEST)-----([A-Za-z0-9+/=\s]+)-----END \1-----$/

// Check only the request envelope. The server parses the CSR and verifies its signature.
function isRequest(bytes: Uint8Array) {
  // C509CertificationRequest is a seven-item CBOR array.
  return (bytes[0] === 0x87 && bytes.length >= 8) || isDerCsr(bytes)
}

function isTextRequest(text: string, allowBase64: boolean) {
  const content = text.trim()
  const match = pemRequest.exec(content)
  if (!match && !allowBase64) return false
  try {
    const binary = atob(match ? match[2] : content)
    return isRequest(Uint8Array.from(binary, (c) => c.charCodeAt(0)))
  } catch {
    return false
  }
}

export function csrRule(t: Translate) {
  return {
    async validator(_rule: unknown, value?: CsrValue) {
      if (!value) return
      if ((typeof value === 'string' ? value.length : value.size) > maxBytes)
        throw new Error(t('Each file must be at most 2 MiB'))
      if (typeof value === 'string') {
        if (isTextRequest(value, false)) return
      } else {
        let bytes: Uint8Array
        try {
          bytes = new Uint8Array(await value.arrayBuffer())
        } catch {
          throw new Error(t('Unable to read the CSR file'))
        }
        if (isRequest(bytes) || isTextRequest(new TextDecoder().decode(bytes), true)) return
      }
      throw new Error(t('Single CSR required'))
    },
  }
}
