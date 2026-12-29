// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import { duration, undefinedExpiry } from './validity.ts'
import { identifierOid } from './identifiers.ts'
import { extensionFields, extensionSettings } from './extension-schema.ts'
import { parseConfiguration } from './codecs.ts'
import {
  isObject,
  type ConfigSchema,
  type Field,
  type JsonObject,
  type JsonValue,
} from './model.ts'

export interface ConfigIssue {
  path: string
  key: string
  params?: Record<string, string>
}

function usageNames(list: JsonValue) {
  return Array.isArray(list) ? list.map((usage) => String(usage).trim().toLowerCase()) : []
}

export function needsSubCaSigningWarning(profile: JsonObject) {
  if (String(profile.certLevel).toLowerCase() !== 'subca' || !Array.isArray(profile.extensions))
    return false
  const extension = profile.extensions.find(
    (e) => isObject(e) && identifierOid(String(e.type), 'ExtensionID') === '2.5.29.15',
  )
  if (!isObject(extension) || !isObject(extension.keyUsage)) return false
  const rules = extension.keyUsage.usages
  return (
    Array.isArray(rules) &&
    rules.some((rule) => isObject(rule) && !usageNames(rule.required).includes('keycertsign'))
  )
}

function validateSubCaExtensions(profile: JsonObject, issues: ConfigIssue[]) {
  const extensions = Array.isArray(profile.extensions) ? profile.extensions : []
  const cab = String(profile.certDomain).toLowerCase() === 'cabforumbr'
  const required = ['BasicConstraints', 'KeyUsage', 'SubjectKeyIdentifier']
  if (cab) required.push('CertificatePolicies', 'CRLDistributionPoints', 'AuthorityInfoAccess')
  for (const type of required) {
    const oid = identifierOid(type, 'ExtensionID')
    const index = extensions.findIndex(
      (e) => isObject(e) && identifierOid(String(e.type), 'ExtensionID') === oid,
    )
    const extension = extensions[index]
    if (!isObject(extension) || extension.required !== true) {
      issues.push({
        path: index < 0 ? 'extensions' : `extensions[${index}].required`,
        key: 'config.subCaRequired',
        params: { extension: type },
      })
      continue
    }
    const path = `extensions[${index}]`
    const critical = type === 'BasicConstraints' || type === 'KeyUsage'
    if ((extension.critical === true) !== critical)
      issues.push({
        path: `${path}.critical`,
        key: critical ? 'config.subCaCritical' : 'config.subCaNonCritical',
        params: { extension: type },
      })
    if (type === 'KeyUsage') {
      const rules = isObject(extension.keyUsage) ? extension.keyUsage.usages : undefined
      if (!Array.isArray(rules) || !rules.length) {
        issues.push({ path: `${path}.keyUsage`, key: 'config.subCaUsage' })
      } else {
        rules.forEach((rule, i) => {
          if (!isObject(rule)) return
          const usages = [rule.required, rule.optional].flatMap(usageNames)
          if (!usages.includes('crlsign') && (cab || !usages.includes('keycertsign')))
            issues.push({
              path: `${path}.keyUsage.usages[${i}]`,
              key: cab ? 'config.cabCaUsage' : 'config.subCaUsage',
            })
        })
      }
    }
  }
}

export function validateConfiguration(text: string, schema: ConfigSchema): ConfigIssue[] {
  let data
  try {
    data = parseConfiguration(text, schema.format)
  } catch (error) {
    // Valid JSON containing 64-bit integers remains editable in advanced mode.
    if (error instanceof Error && error.message === 'config.precision') return []
    return [{ path: '', key: 'config.parseError' }]
  }
  const issues: ConfigIssue[] = []
  const fail = (path: string, key: string) => issues.push({ path, key })
  const visit = (field: Field, value: JsonValue | undefined, path: string) => {
    if (value === undefined || value === null || (value === '' && !field.allowEmpty)) {
      if (field.required) fail(path, 'config.required')
      return
    }
    if (field.kind === 'object' || field.kind === 'map') {
      if (!isObject(value)) return fail(path, 'config.objectRequired')
      if (field.kind === 'object') {
        for (const [key, child] of Object.entries(field.fields || {}))
          if (!child.visible || child.visible(value))
            visit(child, value[key], path ? `${path}.${key}` : key)
      } else
        for (const [key, child] of Object.entries(value))
          visit(field.item || { kind: 'string' }, child, `${path}.${key}`)
      if (typeof value.min === 'number' && typeof value.max === 'number' && value.min > value.max)
        fail(path, 'config.range')
      if (path.startsWith('subject[')) {
        const min = value.minOccurs ?? 1,
          max = value.maxOccurs ?? 1
        if (
          typeof min === 'number' &&
          typeof max === 'number' &&
          (min > max ||
            (value.value != null && (min !== 1 || max !== 1)) ||
            (value.toSAN != null && min > 1))
        )
          fail(path, 'config.occurrence')
      }
      if (
        path.endsWith('.policyConstraints') &&
        value.requireExplicitPolicy == null &&
        value.inhibitPolicyMapping == null
      )
        fail(path, 'config.oneRequired')
      const hasEntries = (v: JsonValue | undefined) => Array.isArray(v) && v.length > 0
      if (
        path.endsWith('.nameConstraints') &&
        !hasEntries(value.permittedSubtrees) &&
        !hasEntries(value.excludedSubtrees)
      )
        fail(path, 'config.oneRequired')
      if (
        (path.endsWith('.extendedKeyUsage') || /\.usages\[\d+\]$/.test(path)) &&
        !hasEntries(value.required) &&
        !hasEntries(value.optional)
      )
        fail(path, 'config.oneRequired')
      if (
        path.endsWith('.microsoftCertificateTemplateInformation') &&
        value.minorVersion != null &&
        value.majorVersion == null
      )
        fail(path, 'config.majorRequired')
      if (
        /\.(permittedSubtrees|excludedSubtrees)\[\d+\]$/.test(path) &&
        ['rfc822Name', 'dnsName', 'directoryName', 'uri', 'ipAddress'].filter(
          (k) => value[k] != null,
        ).length !== 1
      )
        fail(path, 'config.exactlyOne')
      if (
        path.endsWith('.statementValue') &&
        ['constant', 'qcRetentionPeriod', 'qcEuLimitValue', 'pdsLocations'].filter(
          (k) => value[k] != null,
        ).length !== 1
      )
        fail(path, 'config.exactlyOne')
      if (
        /^extensions\[\d+\]$/.test(path) &&
        value.constant != null &&
        value.inRequest != null &&
        value.inRequest !== 'forbidden'
      )
        fail(path, 'config.constantRequest')
      if (/^extensions\[\d+\]$/.test(path) && typeof value.type === 'string') {
        const allowed = extensionSettings(value.type)
        for (const key of Object.keys(extensionFields)) {
          if (value[key] != null && !allowed.includes(key))
            fail(`${path}.${key}`, 'config.extensionMismatch')
        }
      }
      return
    }
    if (field.kind === 'array') {
      if (!Array.isArray(value)) return fail(path, 'config.arrayRequired')
      if (field.min !== undefined && value.length < field.min) fail(path, 'config.nonempty')
      value.forEach((v, i) =>
        visit({ ...(field.item || { kind: 'string' }), required: true }, v, `${path}[${i}]`),
      )
      if (path === 'subject' || path === 'extensions') {
        const names = value
          .filter(isObject)
          .map((v) =>
            identifierOid(
              String(v.type),
              path === 'subject' ? 'AttributeType' : 'ExtensionID',
            ).toLowerCase(),
          )
        if (new Set(names).size !== names.length) fail(path, 'config.duplicate')
      }
      return
    }
    if (field.kind === 'number') {
      const n = schema.format === 'pairs' && typeof value === 'string' ? Number(value) : value
      if (
        typeof n !== 'number' ||
        !Number.isSafeInteger(n) ||
        (field.min !== undefined && n < field.min) ||
        (field.max !== undefined && n > field.max)
      )
        fail(path, 'config.numberRange')
    } else if (field.kind === 'boolean') {
      if (
        schema.format === 'pairs'
          ? typeof value !== 'string' || !['true', 'false'].includes(value.toLowerCase())
          : typeof value !== 'boolean'
      )
        fail(path, 'config.booleanRequired')
    } else if (typeof value !== 'string') fail(path, 'config.stringRequired')
    else if (
      field.kind === 'validity' &&
      !duration(value) &&
      !(field.allowUndefinedExpiry && undefinedExpiry(value))
    )
      fail(path, 'config.validityError')
    else if (
      field.options &&
      !field.custom &&
      !field.options.some((v) => v.toLowerCase() === value.toLowerCase())
    )
      fail(path, 'config.optionRequired')
  }
  if ('certLevel' in schema.fields && String(data.certLevel).toLowerCase() === 'subca')
    validateSubCaExtensions(data, issues)
  visit({ kind: 'object', fields: schema.fields }, data, '')
  if ('slot' in schema.fields && (data.slot != null) === (data['slot-id'] != null))
    fail('slot', 'config.slotExclusive')
  if ('key-id' in schema.fields && (data['key-id'] != null) === (data['key-label'] != null))
    fail('key-id', 'config.keyExclusive')
  if (typeof data['key-id'] === 'string' && !/^(?:[\da-f]{2})+$/i.test(data['key-id']))
    fail('key-id', 'config.hexRequired')
  const slotId = data['slot-id']
  if (
    typeof slotId === 'string' &&
    (!/^[+-]?\d+$/.test(slotId) ||
      BigInt(slotId) < -9223372036854775808n ||
      BigInt(slotId) > 9223372036854775807n)
  )
    fail('slot-id', 'config.slotIdRange')
  if ('notBeforeTime' in schema.fields && typeof data.notBeforeTime === 'string') {
    const time = data.notBeforeTime.trim().toLowerCase()
    const offset = /^([+-]?)(\d+)([dhms])$/.exec(time)
    const seconds: Record<string, number> = { d: 86400, h: 3600, m: 60, s: 1 }
    const valid =
      time.toLowerCase() === 'current' ||
      /^midnight(?::gmt[+-](?:[0-9]|1[0-2]))?$/.test(time) ||
      (offset && (offset[1] !== '-' || Number(offset[2]) * seconds[offset[3].toLowerCase()] <= 600))
    if (!valid) fail('notBeforeTime', 'config.notBeforeHelp')
  }
  return issues
}
