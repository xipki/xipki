// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

// XiPKI ff34862ccf: ExtensionType, ExtensionValueConf, GeneralNameType,
// GeneralSubtreeType, ConstantExtnValue and SubjectKeyIdentifierControl parsers.
import { array, boolean, choice, number, object, string, strings } from './model.ts'

import { identifierNames, identifierOid } from './identifiers.ts'

export const nameTags = [
  'otherName',
  'rfc822Name',
  'DNSName',
  'x400Address',
  'directoryName',
  'ediPartyName',
  'uri',
  'IPAddress',
  'registeredID',
]
export const tripleState = ['forbidden', 'optional', 'required']
export const keyUsages = [
  'digitalSignature',
  'contentCommitment',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
]
export const extendedUsages = identifierNames('ExtendedKeyUsageID')
export const hashAlgorithms = [
  'SHA1',
  'SHA224',
  'SHA256',
  'SHA384',
  'SHA512',
  'SHA3-224',
  'SHA3-256',
  'SHA3-384',
  'SHA3-512',
  'SM3',
]
export const constant = object({
  type: choice(
    ['RAW', 'ASN1', 'OCTETSTRING', 'BITSTRING', 'UTF8', 'PRINTABLE', 'INTEGER', 'NULL'],
    {
      required: true,
    },
  ),
  value: string({
    required: true,
    allowEmpty: true,
    help: 'config.constantHelp',
    visible: (constant) => constant.type !== 'NULL',
  }),
})
const generalName = object({
  modes: strings([...nameTags, ...identifierNames('OtherNameID')], { required: true, min: 1 }),
  otherNameTypes: strings(identifierNames('OtherNameID'), { help: 'config.oidHelp' }),
})
const subtree = object(
  {
    rfc822Name: string(),
    dnsName: string(),
    directoryName: string(),
    uri: string(),
    ipAddress: string(),
  },
  { help: 'config.subtreeHelp' },
)
const range = object(
  {
    min: number({ min: -2147483648, required: true }),
    max: number({ min: -2147483648, required: true }),
  },
  { required: true },
)

export const extensionFields = {
  authorityInfoAccess: object({ includeCaIssuers: boolean(), includeOcsp: boolean() }),
  subjectKeyIdentifier: object({
    method: choice(['METHOD1', 'METHOD2']),
    hashAlgo: choice(hashAlgorithms, { custom: true }),
    truncateMethod: choice(['LEFT', 'RIGHT']),
    truncateByteSize: number(),
  }),
  basicConstraints: object({ pathLen: number({ required: true }) }),
  biometricInfo: object({
    types: array(choice(['picture', 'handwrittenSignature']), { required: true, min: 1 }),
    hashAlgorithms: strings(hashAlgorithms, { required: true, min: 1 }),
    includeSourceDataUri: choice(tripleState, { required: true }),
  }),
  certificatePolicies: object({
    certificatePolicyInformations: array(
      object({
        policyIdentifier: choice(identifierNames('CertificatePolicyID'), {
          custom: true,
          required: true,
          help: 'config.oidHelp',
        }),
        policyQualifiers: array(
          object({
            type: choice(['cpsUri', 'userNotice'], { required: true }),
            value: string({ required: true }),
          }),
        ),
      }),
      { required: true, min: 1 },
    ),
  }),
  constant,
  extendedKeyUsage: object({
    required: strings(extendedUsages),
    optional: strings(extendedUsages),
  }),
  inhibitAnyPolicy: object({ skipCerts: number({ required: true }) }),
  keyUsage: object({
    usages: array(
      object({
        appliesTo: strings(undefined, { help: 'config.keySpecHelp' }),
        required: array(choice(keyUsages)),
        optional: array(choice(keyUsages)),
      }),
      { required: true, min: 1 },
    ),
  }),
  nameConstraints: object({ permittedSubtrees: array(subtree), excludedSubtrees: array(subtree) }),
  policyMappings: object({
    mappings: array(
      object({
        issuerDomainPolicy: string({ required: true, help: 'config.oidHelp' }),
        subjectDomainPolicy: string({ required: true, help: 'config.oidHelp' }),
      }),
      { required: true, min: 1 },
    ),
  }),
  policyConstraints: object({ requireExplicitPolicy: number(), inhibitPolicyMapping: number() }),
  privateKeyUsagePeriod: object({ validity: { kind: 'validity', required: true } }),
  qcStatements: object({
    qcStatements: array(
      object({
        statementId: choice(identifierNames('QCStatementID'), {
          custom: true,
          required: true,
          help: 'config.oidHelp',
        }),
        statementValue: object(
          {
            constant,
            qcRetentionPeriod: number(),
            qcEuLimitValue: object({
              currency: string({ required: true }),
              amount: range,
              exponent: range,
            }),
            pdsLocations: array(
              object({
                url: string({ required: true }),
                language: string({ required: true }),
              }),
            ),
          },
          { help: 'config.qcValueHelp' },
        ),
      }),
      { required: true, min: 1 },
    ),
  }),
  smimeCapabilities: object({
    capabilities: array(
      object({
        capabilityId: string({ required: true, help: 'config.oidHelp' }),
        parameter: number({ min: -2147483648 }),
      }),
      { required: true, min: 1 },
    ),
  }),
  subjectAltName: generalName,
  subjectInfoAccess: object({
    accesses: array(
      object({
        accessMethod: choice(identifierNames('AccessMethodID'), {
          custom: true,
          required: true,
          help: 'config.oidHelp',
        }),
        accessLocation: { ...generalName, required: true },
      }),
      { required: true, min: 1 },
    ),
  }),
  subjectDirectoryAttributes: object({
    types: strings(undefined, { required: true, min: 1, help: 'config.oidHelp' }),
  }),
  tlsFeature: object({ features: array(number({ max: 65535 }), { required: true, min: 1 }) }),
  cccExtensionSchema: object({ version: number({ required: true }) }),
  microsoftCertificateTemplateName: object({
    nameType: choice(['STRICT', 'UTF8String', 'BMPString'], { required: true }),
    name: string({ required: true }),
  }),
  microsoftCertificateTemplateInformation: object({
    ID: string({ required: true, help: 'config.oidHelp' }),
    majorVersion: number(),
    minorVersion: number(),
  }),
  microsoftSID: object({
    revisions: array(number({ max: Number.MAX_SAFE_INTEGER }), { required: true, min: 1 }),
    authorities: array(number({ max: Number.MAX_SAFE_INTEGER }), { required: true, min: 1 }),
  }),
  spdmCertOids: object({
    oids: array(
      object({
        type: string({ required: true, help: 'config.oidHelp' }),
        definition: string({ help: 'config.base64Help' }),
      }),
      { required: true, min: 1 },
    ),
  }),
  stirJWTClaimConstraints: object({
    mustInclude: strings(undefined, { required: true }),
    permittedValues: array(
      object({
        claim: string({ required: true }),
        permitted: strings(undefined, { required: true, min: 1 }),
      }),
    ),
  }),
  masaUrl: object({ url: string({ required: true }) }),
  mrtdDocumentTypes: object({ types: strings(['P', 'ID', 'V'], { required: true, min: 1 }) }),
}

const extensionValueKeys: Record<string, string> = {
  '2.5.29.9': 'subjectDirectoryAttributes',
  '2.5.29.14': 'subjectKeyIdentifier',
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.19': 'basicConstraints',
  '1.3.6.1.5.5.7.1.2': 'biometricInfo',
  '2.5.29.32': 'certificatePolicies',
  '2.5.29.37': 'extendedKeyUsage',
  '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
  '2.5.29.30': 'nameConstraints',
  '2.5.29.33': 'policyMappings',
  '2.5.29.36': 'policyConstraints',
  '2.5.29.16': 'privateKeyUsagePeriod',
  '2.5.29.54': 'inhibitAnyPolicy',
  '1.3.6.1.5.5.7.1.11': 'subjectInfoAccess',
  '1.2.840.113549.1.9.15': 'smimeCapabilities',
  '1.3.6.1.5.5.7.1.3': 'qcStatements',
  '1.3.6.1.5.5.7.1.24': 'tlsFeature',
  '1.3.6.1.4.1.41577.5.1': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.2': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.5': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.6': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.7': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.8': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.9': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.10': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.14': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.15': 'cccExtensionSchema',
  '1.3.6.1.4.1.41577.5.17': 'cccExtensionSchema',
  '1.3.6.1.4.1.311.20.2': 'microsoftCertificateTemplateName',
  '1.3.6.1.4.1.311.21.7': 'microsoftCertificateTemplateInformation',
  '1.3.6.1.4.1.311.25.2': 'microsoftSID',
  '1.3.6.1.4.1.412.274.6': 'spdmCertOids',
  '1.3.6.1.5.5.7.1.27': 'stirJWTClaimConstraints',
  '1.3.6.1.5.5.7.1.32': 'masaUrl',
  '2.23.136.1.1.6.2': 'mrtdDocumentTypes',
}

export function extensionSettings(type: string): string[] {
  const oid = identifierOid(type, 'ExtensionID')
  const key = extensionValueKeys[oid]
  const keys = key ? [key] : []
  if (!['2.5.29.17', '1.3.6.1.5.5.7.1.11', '1.3.6.1.5.5.7.1.2'].includes(oid)) keys.push('constant')
  return keys
}
