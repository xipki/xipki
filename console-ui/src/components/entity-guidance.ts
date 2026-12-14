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
  typeOptions?: string[]
  types: Record<string, TypeGuide>
}

// The CA supplies available plugin types; guidance describes their prerequisites.
export const entityGuidance: Partial<Record<EntityResource, ResourceGuide>> = {
  SIGNER: {
    usage: 'Signer usage guidance',
    nameExample: 'crl-signer',
    supportedTypeKey: 'signerTypes',
    types: {
      pkcs12: {
        description: 'PKCS12 signer type description',
        note: 'File signer configuration guidance',
      },
      jceks: {
        description: 'JCEKS signer type description',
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
