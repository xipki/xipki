// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

// XiPKI ff34862ccf: XijsonCertprofileType and RdnType parser fields.
import {
  array,
  boolean,
  choice,
  number,
  object,
  string,
  strings,
  type ConfigSchema,
  isObject,
} from './model.ts'
import { extensionFields, nameTags, tripleState } from './extension-schema.ts'

import { keySpecs, signAlgorithms, identifierNames } from './identifiers.ts'
export { keySpecs, signAlgorithms } from './identifiers.ts'

// The shipped SubCA example supplies the defaults for the three common mandatory extensions.
import sample from '../../../../../../assemblies/xipki-setup/src/assembly/unfiltered/x509/xipki-mgmt-cli/xipki/ca-setup/certprofile/certprofile-subca.json' with { type: 'json' }
const sampleExtensions: unknown[] = sample.extensions
export const subCaDefaults = sampleExtensions
  .filter(isObject)
  .filter((ext) =>
    ['SubjectKeyIdentifier', 'BasicConstraints', 'KeyUsage'].includes(String(ext.type)),
  )

export const profileSchema: ConfigSchema = {
  format: 'json',
  fields: {
    certLevel: choice(['RootCA', 'SubCA', 'CROSS', 'EndEntity'], { required: true }),
    certDomain: choice(['RFC5280', 'CABForumBR']),
    validity: { kind: 'validity', required: true, allowUndefinedExpiry: true },
    notBeforeTime: choice(
      [
        'current',
        'midnight',
        ...Array.from({ length: 25 }, (_, i) => `midnight:GMT${i < 12 ? '' : '+'}${i - 12}`),
        '-5m',
        '-10m',
      ],
      { custom: true, required: true, help: 'config.notBeforeHelp' },
    ),
    notAfterMode: choice(['STRICT', 'CUTOFF', 'BY_CA'], { custom: true }),
    maxSize: number({ min: -2147483648 }),
    keypairGeneration: choice(['Forbidden', 'InheritCA', ...keySpecs], {
      custom: true,
      help: 'config.keyGenerationHelp',
    }),
    signatureAlgorithms: strings(signAlgorithms, { ordered: true, help: 'config.signAlgoHelp' }),
    keyAlgorithms: strings(keySpecs, { help: 'config.keySpecHelp' }),
    keepSubjectOrder: boolean(),
    subject: array(
      object({
        type: choice(identifierNames('AttributeType'), {
          custom: true,
          required: true,
          help: 'config.oidHelp',
        }),
        minOccurs: number(),
        maxOccurs: number(),
        value: string(),
        toSAN: choice(nameTags),
        regex: string({ help: 'config.regexHelp' }),
        printableString: boolean(),
      }),
      { required: true },
    ),
    keepExtensionsOrder: boolean(),
    extensions: array(
      object({
        type: choice(identifierNames('ExtensionID'), {
          custom: true,
          required: true,
          help: 'config.oidHelp',
        }),
        critical: boolean(),
        required: boolean(),
        inRequest: choice(tripleState),
        ...extensionFields,
      }),
      { required: true },
    ),
    metadata: { kind: 'map', item: string() },
  },
}
