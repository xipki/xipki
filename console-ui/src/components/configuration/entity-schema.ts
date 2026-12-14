// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

// SignerConf/P12SignerFactory/P11SignerFactory: pkix 7.0.0-20261101.153340-4.
// Keypair generators and OCSP publisher: XiPKI ff34862ccf.
import { boolean, choice, number, string, type ConfigSchema } from './model.ts'
import { hashAlgorithms } from './extension-schema.ts'
import { keySpecs, profileSchema, signAlgorithms } from './profile-schema.ts'

const slot = {
  module: string({ help: 'config.moduleHelp' }),
  slot: number(),
  'slot-id': string({ help: 'config.slotIdHelp' }),
}
const signer = {
  algo: choice(signAlgorithms, { custom: true, help: 'config.signerAlgoHelp' }),
  mode: choice(['RSAPKCS1', 'RSAPSS']),
  hash: choice(hashAlgorithms, { custom: true }),
  parallelism: number({ min: 1 }),
  'key-label': string(),
}
const keyspecs = string({ help: 'config.keyspecsHelp', options: keySpecs, custom: true })

export function configurationSchema(resource: string, type: string): ConfigSchema | undefined {
  const kind = type.toLowerCase()
  if (resource === 'PROFILE') return kind === 'xijson' ? profileSchema : undefined
  if (resource === 'SIGNER') {
    if (kind === 'pkcs12' || kind === 'jceks')
      return {
        format: 'pairs',
        fields: {
          ...signer,
          keystore: string({ required: true, secret: true, help: 'config.keystoreHelp' }),
          password: string({ secret: true, help: 'config.passwordHelp' }),
        },
      }
    if (kind === 'pkcs11')
      return {
        format: 'pairs',
        fields: {
          ...signer,
          ...slot,
          'key-id': string({ help: 'config.keyIdHelp' }),
        },
      }
  }
  if (resource === 'PUBLISHER' && kind === 'ocsp')
    return {
      format: 'pairs',
      fields: {
        datasource: string({ required: true, help: 'config.datasourceHelp' }),
        'publish.goodcerts': boolean(),
      },
    }
  if (resource === 'KEYPAIRGEN') {
    if (kind === 'software') return { format: 'pairs', fields: { keyspecs } }
    if (kind === 'pkcs11') return { format: 'pairs', fields: { ...slot, keyspecs } }
    if (kind === 'keypool')
      return {
        format: 'pairs',
        fields: {
          keyspecs,
          datasource: string({ required: true, help: 'config.datasourceHelp' }),
          password: string({ required: true, secret: true, help: 'config.keypoolPasswordHelp' }),
        },
      }
  }
  return undefined
}
