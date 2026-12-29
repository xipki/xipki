// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import test from 'node:test'
import assert from 'node:assert/strict'
import { parseConfiguration, updateConfiguration } from '../src/components/configuration/codecs.ts'
import { profileSchema, subCaDefaults } from '../src/components/configuration/profile-schema.ts'
import { validateConfiguration } from '../src/components/configuration/validation.ts'
import { configurationSchema } from '../src/components/configuration/entity-schema.ts'
import { configurationRule } from '../src/components/configuration/form-rule.ts'
import { readdirSync, readFileSync } from 'node:fs'
import {
  certificateBase64,
  certificateRule,
  normalizeCertificate,
} from '../src/components/configuration/certificate-input.ts'
import { resources } from '../src/i18n/catalog.ts'

test('profile edits preserve unknown fields, false, zero, null and ordering', () => {
  const original =
    '{ "validity":"1y", "future":{"number":0,"flag":false,"v":null},' +
    '"subject":[{"type":"CN","future":7},{"type":"O"}],"extensions":[] }'
  assert.equal(updateConfiguration(original, 'json', ['validity'], '1y'), original)
  const edited = JSON.parse(updateConfiguration(original, 'json', ['subject', 0, 'value'], 'test'))
  assert.deepEqual(edited.future, { number: 0, flag: false, v: null })
  assert.deepEqual(edited.subject, [{ type: 'CN', future: 7, value: 'test' }, { type: 'O' }])
  assert.deepEqual(edited.extensions, [])
})

test('ConfPairs escapes delimiters and preserves unrelated values and duplicates', () => {
  const original = String.raw`password=a\,b\=c,algo=SHA256withRSA,future=one,future=two`
  assert.equal(parseConfiguration(original, 'pairs').password, 'a,b=c')
  assert.equal(parseConfiguration(original, 'pairs').future, 'two')
  assert.equal(updateConfiguration(original, 'pairs', ['algo'], 'SHA256withRSA'), original)
  const edited = updateConfiguration(original, 'pairs', ['algo'], 'SHA384withRSA')
  assert.ok(edited.includes('future=one,future=two'))
  assert.equal(parseConfiguration(edited, 'pairs').password, 'a,b=c')
  assert.equal(parseConfiguration(edited, 'pairs').algo, 'SHA384withRSA')
  assert.equal(parseConfiguration(String.raw`pa\ssword=value`, 'pairs').pasword, 'value')
})

test('XiPKI full-line comments remain exact until a field changes', () => {
  const raw = '{\n # a comment\n "validity":"1y",\n // another comment\n "future":true\n}'
  assert.equal(updateConfiguration(raw, 'json', ['validity'], '1y'), raw)
  assert.deepEqual(JSON.parse(updateConfiguration(raw, 'json', ['validity'], '2y')), {
    validity: '2y',
    future: true,
  })
})

test('unsafe JSON numeric precision and malformed input cannot be rewritten by forms', () => {
  assert.throws(() => parseConfiguration('{"n":9223372036854775807}', 'json'))
  assert.throws(() => updateConfiguration('{broken', 'json', ['validity'], '1y'))
  assert.throws(() => parseConfiguration('password=trailing\\', 'pairs'))
  assert.throws(() => updateConfiguration('{}', 'json', ['__proto__', 'polluted'], true))
  assert.equal({}.polluted, undefined)
})

test('profile validation detects required data, duplicate subjects and occurrence constraints', () => {
  const conf = {
    certLevel: 'EndEntity',
    validity: '1y',
    notBeforeTime: 'current',
    subject: [{ type: 'CN', minOccurs: 2, maxOccurs: 1 }],
    extensions: [],
  }
  assert.ok(
    validateConfiguration(JSON.stringify(conf), profileSchema).some(
      (e) => e.key === 'config.occurrence',
    ),
  )
  conf.subject = [{ type: 'CN' }, { type: 'CN' }]
  assert.ok(
    validateConfiguration(JSON.stringify(conf), profileSchema).some(
      (e) => e.key === 'config.duplicate',
    ),
  )
  conf.subject = [{ type: 'CN' }]
  assert.deepEqual(validateConfiguration(JSON.stringify(conf), profileSchema), [])
})

test('official QA profiles round-trip through the form for this XiPKI revision', () => {
  const qa = new URL('../../../../assemblies/xipki-qa/src/assembly/unfiltered/', import.meta.url)
  for (const category of [
    'x509/xipki-qa-cli/qa/cab/certprofile/',
    'x509/xipki-qa-cli/qa/certprofile/',
    'c509/xipki-qa-cli/qa/certprofile/',
  ]) {
    const directory = new URL(category, qa)
    const profiles = readdirSync(directory).filter((name) => name.endsWith('.json'))
    assert.ok(profiles.length > 0, category)
    for (const name of profiles) {
      const input = readFileSync(new URL(name, directory), 'utf8')
      const profile = parseConfiguration(input, 'json')
      assert.deepEqual(validateConfiguration(input, profileSchema), [], name)
      assert.equal(updateConfiguration(input, 'json', ['validity'], profile.validity), input, name)
      const edited = updateConfiguration(input, 'json', ['validity'], '17d')
      assert.deepEqual(JSON.parse(edited), { ...profile, validity: '17d' }, name)
      assert.deepEqual(validateConfiguration(edited, profileSchema), [], name)
    }
  }
})

test('every built-in field has bilingual labels and meaningful help', () => {
  const all = [
    profileSchema,
    configurationSchema('SIGNER', 'pkcs12'),
    configurationSchema('SIGNER', 'pkcs11'),
    configurationSchema('PUBLISHER', 'ocsp'),
    configurationSchema('KEYPAIRGEN', 'keypool'),
  ]
  const walk = (field) => {
    for (const [key, child] of Object.entries(field.fields || {})) {
      for (const locale of ['en-US', 'zh-CN']) {
        const messages = resources[locale].configuration
        assert.ok(messages[child.label || `config.field.${key}`], `${locale}: ${key}`)
        assert.ok(messages[child.help || `config.help.${key}`], `${locale}: ${key}`)
      }
      walk(child)
    }
    if (field.item) walk(field.item)
  }
  all.forEach(walk)
})

test('hardware signer constraints require one slot and one key selector', () => {
  const schema = configurationSchema('SIGNER', 'pkcs11')
  assert.ok(validateConfiguration('module=default', schema).length >= 2)
  assert.deepEqual(validateConfiguration('module=default,slot=0,key-id=01ff', schema), [])
  assert.ok(validateConfiguration('slot=0,key-id=01,key-label=label', schema).length)
  assert.ok(validateConfiguration('slot-id=9223372036854775808,key-label=test', schema).length)
})

test('profile constraints catch backdating and empty usage rules while allowing unknown OIDs', () => {
  const base = {
    certLevel: 'EndEntity',
    validity: '1y',
    notBeforeTime: '-11m',
    subject: [],
    extensions: [],
  }
  assert.ok(
    validateConfiguration(JSON.stringify(base), profileSchema).some(
      (e) => e.path === 'notBeforeTime',
    ),
  )
  base.notBeforeTime = 'current'
  base.extensions = [{ type: '1.2.3.4', future: { enabled: true } }]
  assert.deepEqual(validateConfiguration(JSON.stringify(base), profileSchema), [])
  base.extensions = [{ type: 'keyUsage', keyUsage: { usages: [{ required: [], optional: [] }] } }]
  assert.ok(validateConfiguration(JSON.stringify(base), profileSchema).length)
})

test('the shared SubCA defaults also match the C509 profile', () => {
  const sample = new URL(
    '../../../../assemblies/xipki-setup/src/assembly/unfiltered/c509/xipki-mgmt-cli/xipki/ca-setup/certprofile/certprofile-subca.json',
    import.meta.url,
  )
  const types = ['SubjectKeyIdentifier', 'BasicConstraints', 'KeyUsage']
  const extensions = JSON.parse(readFileSync(sample, 'utf8')).extensions
  assert.deepEqual(
    subCaDefaults,
    extensions.filter((e) => types.includes(e.type)),
  )
})

test('C509 preview preserves the original CBOR in binary and PEM files', () => {
  const bytes = readFileSync(
    new URL(
      '../../../../pkix-cbor/src/test/resources/c509-test-vectors-05/cert/selfsign-secp256r1/c509cert-t2.bin',
      import.meta.url,
    ),
  )
  const base64 = bytes.toString('base64')
  const pem = '-----BEGIN C509 CERTIFICATE-----\n' + base64 + '\n-----END C509 CERTIFICATE-----'
  assert.equal(certificateBase64(bytes), base64)
  assert.equal(certificateBase64(Buffer.from(pem)), base64)
  assert.equal(normalizeCertificate(base64), base64)
  assert.throws(() => normalizeCertificate(pem + '\n' + pem), /singleCertificate/)
})

test('single public certificates normalize from DER, PEM and wrapped base64', () => {
  const der = readFileSync(
    new URL('../../../../ocsp-server/src/test/resources/crls/ca.crt', import.meta.url),
  )
  const encoded = der.toString('base64')
  const wrapped = encoded.match(/.{1,64}/g).join('\r\n')
  const pem = `-----BEGIN CERTIFICATE-----\r\n${wrapped}\r\n-----END CERTIFICATE-----`
  for (const input of [encoded, wrapped, pem]) assert.equal(normalizeCertificate(input), encoded)
  for (const input of [der, Buffer.from(pem)]) assert.equal(certificateBase64(input), encoded)

  const key = '-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----'
  for (const invalid of [key, pem + '\n' + pem, 'AQID', '%%%']) {
    assert.throws(() => normalizeCertificate(invalid), /singleCertificate/)
    assert.throws(() => certificateBase64(Buffer.from(invalid)), /singleCertificate/)
  }
  for (const invalid of [
    new Uint8Array([]),
    der.subarray(0, -1),
    Buffer.concat([der, der]),
    // Key container, public-key and CSR envelopes, all without private key material.
    Buffer.from([0x30, 3, 0x02, 1, 0]),
    Buffer.from([0x30, 5, 0x30, 0, 0x03, 1, 0]),
    Buffer.from([0x30, 14, 0x30, 3, 0x02, 1, 0, 0x30, 3, 6, 1, 1, 3, 2, 0, 1]),
  ]) {
    assert.throws(() => certificateBase64(invalid), /singleCertificate/)
  }
  assert.throws(() => certificateBase64(new Uint8Array(98305)), /certificateSize/)
})

test('certificate form rule blocks pending and rejected replacements while allowing explicit clear', async () => {
  const rule = certificateRule((message) => message)
  await rule.validator({}, undefined)
  await rule.validator({}, '')
  for (const error of [
    'config.certificateReading',
    'config.singleCertificate',
    'config.certificateSize',
  ]) {
    await assert.rejects(rule.validator({}, { error }), (ex) => ex.message === error)
  }
  await assert.rejects(rule.validator({}, 'AQID'), /singleCertificate/)
})

test('legal upstream durations, normalized start times, empty constants and booleans remain editable', () => {
  const profile = {
    certLevel: 'EndEntity',
    validity: '2w',
    notBeforeTime: ' MIDNIGHT:gmt+8 ',
    subject: [],
    extensions: [{ type: '1.2.3.4', constant: { type: 'UTF8', value: '' } }],
  }
  for (const validity of ['2w', '2W', '365', '+365', '001d']) {
    profile.validity = validity
    assert.deepEqual(validateConfiguration(JSON.stringify(profile), profileSchema), [], validity)
  }
  for (const start of ['CURRENT', '-5M', '10H']) {
    profile.notBeforeTime = start
    assert.deepEqual(validateConfiguration(JSON.stringify(profile), profileSchema), [], start)
  }
  assert.deepEqual(
    validateConfiguration(
      'datasource=ocsp,publish.goodcerts=TRUE',
      configurationSchema('PUBLISHER', 'ocsp'),
    ),
    [],
  )
  profile.extensions = [
    { type: 'privateKeyUsagePeriod', privateKeyUsagePeriod: { validity: 'UNDEFINED' } },
  ]
  assert.ok(validateConfiguration(JSON.stringify(profile), profileSchema).length)
})

test('numeric extension arrays reject empty or null entries and duplicate aliases identify the same OID', () => {
  const profile = {
    certLevel: 'EndEntity',
    validity: '1y',
    notBeforeTime: 'current',
    subject: [],
    extensions: [{ type: 'TLSFeature', tlsFeature: { features: [''] } }],
  }
  assert.ok(validateConfiguration(JSON.stringify(profile), profileSchema).length)
  profile.extensions[0].tlsFeature.features = [null]
  assert.ok(validateConfiguration(JSON.stringify(profile), profileSchema).length)
  profile.extensions = [{ type: 'subjectAlternativeName' }, { type: '2.5.29.17' }]
  assert.ok(
    validateConfiguration(JSON.stringify(profile), profileSchema).some(
      (e) => e.key === 'config.duplicate',
    ),
  )
})

test('SubCA extensions must be present with valid flags and CA usages', () => {
  const path =
    '../../../../assemblies/xipki-setup/src/assembly/unfiltered/x509/xipki-mgmt-cli/xipki/ca-setup/certprofile/certprofile-subca.json'
  const profile = JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'))
  const validate = (extensions, conf = profile) =>
    validateConfiguration(JSON.stringify({ ...conf, extensions }), profileSchema)
  assert.deepEqual(validate(profile.extensions), [])
  const missing = validate([])
  assert.deepEqual(missing.map((issue) => issue.params.extension).sort(), [
    'BasicConstraints',
    'KeyUsage',
    'SubjectKeyIdentifier',
  ])
  const partial = validate([{ type: 'KeyUsage' }])
  assert.equal(
    partial.find((i) => i.params.extension === 'KeyUsage').path,
    'extensions[0].required',
  )
  const usage = profile.extensions.find((e) => e.type === 'KeyUsage')
  usage.type = '2.5.29.15'
  usage.critical = false
  assert.equal(validate(profile.extensions)[0].key, 'config.subCaCritical')
  usage.critical = true
  delete usage.keyUsage
  assert.equal(validate(profile.extensions)[0].key, 'config.subCaUsage')
  usage.keyUsage = {
    usages: [
      { appliesTo: ['RSA3072'], required: ['keyCertSign'] },
      { required: ['digitalSignature'] },
    ],
  }
  assert.ok(validate(profile.extensions)[0].path.endsWith('usages[1]'))
  usage.keyUsage.usages[1].required = ['CRLSIGN']
  assert.deepEqual(validate(profile.extensions), [])
  assert.ok(
    validate(profile.extensions, { ...profile, certDomain: 'CABForumBR' }).some(
      (i) => i.params?.extension === 'CertificatePolicies',
    ),
  )
})

test('untouched generator configuration follows the selected plugin requirements', async () => {
  const validate = (type, value) =>
    configurationRule('KEYPAIRGEN', type, (key) => key).validator(null, value)
  await assert.rejects(validate('keypool'), /datasource/)
  await assert.rejects(validate(' KEYPOOL ', null), /datasource/)
  await assert.rejects(validate('keypool', 'datasource=test'), /password/)
  await assert.rejects(validate('pkcs11'), /slot/)
  await validate('keypool', 'datasource=test,password=example')
  await validate('pkcs11', 'slot=0')
  await validate('software')
  await validate('custom')
})
