// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import api from './client'
import type { ApiEnvelope } from '../types/api'

export interface CertificateSummary {
  base64: string
  subject: string
  issuer: string
  serial: string
  notBefore: string
  notAfter: string
  fingerprint: string
}
export const configurationApi = {
  certificate: (certificate: string, signal?: AbortSignal) =>
    api.post<ApiEnvelope<CertificateSummary>>(
      '/api/configuration/certificate',
      { certificate },
      { signal },
    ),
}
