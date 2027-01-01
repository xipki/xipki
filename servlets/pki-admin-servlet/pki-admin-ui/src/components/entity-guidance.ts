// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

export type EntityResource = 'SIGNER' | 'REQUESTOR' | 'PUBLISHER' | 'KEYPAIRGEN'

interface TypeGuide {
  description: string
  note: string
}
interface ResourceGuide {
  usage: string
  nameExample: string
  supportedTypeKey?: 'signerTypes' | 'publisherTypes'
  /** Types of the CA catalog the PKI Admin does not offer. */
  hiddenTypes?: string[]
  typeOptions?: string[]
  types: Record<string, TypeGuide>
}

// The CA supplies available plugin types; guidance describes their prerequisites.
export const entityGuidance: Partial<Record<EntityResource, ResourceGuide>> = {
  SIGNER: {
    usage: 'Signer usage guidance',
    nameExample: 'crl-signer',
    supportedTypeKey: 'signerTypes',
    // JCEKS keystores hold only secret keys for HMAC signers; not offered in the PKI Admin
    hiddenTypes: ['jceks'],
    types: {
      pkcs12: {
        description: 'PKCS12 signer type description',
        note: 'File signer configuration guidance',
      },
      pkcs11: {
        description: 'PKCS11 signer type description',
        note: 'Hardware signer configuration guidance',
      },
    },
  },
  REQUESTOR: {
    usage: 'Requestor usage guidance',
    nameExample: 'cmp-client',
    typeOptions: ['cert'],
    types: {
      cert: {
        description: 'Certificate requestor type description',
        note: 'Certificate requestor configuration guidance',
      },
    },
  },
  PUBLISHER: {
    usage: 'Publisher usage guidance',
    nameExample: 'ocsp-publisher',
    supportedTypeKey: 'publisherTypes',
    types: {
      ocsp: {
        description: 'OCSP publisher type description',
        note: 'OCSP publisher configuration guidance',
      },
    },
  },
}
