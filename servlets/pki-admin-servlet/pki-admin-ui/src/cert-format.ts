// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

import { useEffect, useState } from 'react'
import api from './api/client'

/** Certificate format of the CA system. */
export type CertFormat = 'X509' | 'C509'

let pending: Promise<CertFormat | null> | null = null

/**
 * Loads the certificate format of the CA system once; it does not change at runtime. A failed
 * request (e.g. CA unavailable) is retried on the next call.
 */
export function loadCertFormat(): Promise<CertFormat | null> {
  if (!pending) {
    pending = api
      .get<{ data?: string }>('/api/system/cert-format')
      .then((res) => {
        const format = res.data.data
        return format === 'X509' || format === 'C509' ? format : null
      })
      .catch(() => {
        pending = null
        return null
      })
  }
  return pending
}

/** The certificate format of the CA system, null until known. */
export function useCertFormat(): CertFormat | null {
  const [format, setFormat] = useState<CertFormat | null>(null)
  useEffect(() => {
    let alive = true
    void loadCertFormat().then((value) => {
      if (alive) setFormat(value)
    })
    return () => {
      alive = false
    }
  }, [])
  return format
}

/** Display name of the certificate format. */
export const certFormatLabel = (format: CertFormat | null): string | null =>
  format === 'X509' ? 'X.509' : format === 'C509' ? 'C509' : null

/**
 * Name of the binary encoding of CSRs, certificates, CRLs and OCSP messages: CBOR for C509, DER
 * for X.509 (also while the format is not yet known).
 */
export const binaryEncoding = (format: CertFormat | null): string =>
  format === 'C509' ? 'CBOR' : 'DER'
