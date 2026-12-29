// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import {
  isObject,
  type ConfigFormat,
  type ConfigPath,
  type ConfigSchema,
  type JsonObject,
  type JsonValue,
} from './model.ts'

interface Pair {
  raw: string
  name: string
  value: string
  valueStart: number
  end: number
}
const forbiddenKeys = new Set(['__proto__', 'prototype', 'constructor'])

function pairs(text: string, allowIncomplete = false): Pair[] {
  const result: Pair[] = []
  let start = 0,
    name = '',
    value = '',
    valueStart = 0
  for (let i = 0; i <= text.length; i++) {
    const c = text[i]
    if (c === ',' || c === undefined) {
      if (i > start) {
        if (valueStart && name)
          result.push({ raw: text.slice(start, i), name, value, valueStart, end: i })
        else if (!allowIncomplete) throw new Error('config.invalidPairs')
      }
      start = i + 1
      name = ''
      value = ''
      valueStart = 0
    } else if (c === '\\') {
      if (i + 1 >= text.length) {
        if (!allowIncomplete) throw new Error('config.invalidPairs')
        continue
      }
      // XiPKI ConfPairs drops an escaped pair in names (not in values).
      i++
      if (valueStart) value += text[i]
    } else if (c === '=' && !valueStart) valueStart = i + 1
    else if (valueStart) value += c
    else name += c
  }
  return result
}

export function selectionContainsSecret(
  text: string,
  schema: ConfigSchema,
  start: number,
  end: number,
): boolean {
  if (schema.format !== 'pairs' || start === end) return false
  const secrets = Object.keys(schema.fields).filter((key) => schema.fields[key].secret)
  if (!secrets.length) return false
  // An unfinished field must not prevent selection of unrelated public fields.
  return pairs(text, true).some(
    (pair) =>
      pair.end > pair.valueStart &&
      secrets.includes(pair.name.trim().toLowerCase()) &&
      start < pair.end &&
      end > pair.valueStart,
  )
}

export function parseConfiguration(text: string, format: ConfigFormat): JsonObject {
  if (!text.trim()) return {}
  if (format === 'pairs') return Object.fromEntries(pairs(text).map((p) => [p.name, p.value]))
  // JsonInputStream permits full-line / or # comments after the first newline.
  const json = text
    .split(/\r\n|\r|\n/)
    .map((line, index) => (index > 0 && /^[\t\b\f ]*[\/#]/.test(line) ? '' : line))
    .join('\n')
  const value: unknown = JSON.parse(json, (_key, v: unknown) => {
    if (
      typeof v === 'number' &&
      (!Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v)))
    )
      throw new Error('config.precision')
    return v
  })
  if (!isObject(value)) throw new Error('config.objectRequired')
  return value
}

export function atPath(object: JsonValue, path: ConfigPath): JsonValue | undefined {
  let value: JsonValue | undefined = object
  for (const key of path) {
    if (Array.isArray(value) && typeof key === 'number') value = value[key]
    else if (isObject(value) && Object.prototype.hasOwnProperty.call(value, key)) value = value[key]
    else return undefined
  }
  return value
}

export function configPath(path: ConfigPath): string {
  return path
    .map((key, index) => (typeof key === 'number' ? `[${key}]` : `${index ? '.' : ''}${key}`))
    .join('')
}

/** Value-free summaries never contain passwords, keystores or certificate contents. */
export function changedConfigurationFields(
  before: string,
  after: string,
  format: ConfigFormat,
): string[] {
  if (before === after) return []
  const old = parseConfiguration(before, format),
    current = parseConfiguration(after, format)
  const paths: string[] = []
  const visit = (left: JsonValue | undefined, right: JsonValue | undefined, path: ConfigPath) => {
    if (JSON.stringify(left) === JSON.stringify(right)) return
    if (isObject(left) && isObject(right)) {
      for (const key of new Set([...Object.keys(left), ...Object.keys(right)]))
        visit(left[key], right[key], [...path, key])
    } else paths.push(configPath(path))
  }
  visit(old, current, [])
  return paths
}

export function updateConfiguration(
  text: string,
  format: ConfigFormat,
  path: ConfigPath,
  value: JsonValue | undefined,
): string {
  if (!path.length || path.some((k) => forbiddenKeys.has(String(k))))
    throw new Error('config.invalidPath')
  const document = parseConfiguration(text, format)
  if (JSON.stringify(atPath(document, path)) === JSON.stringify(value)) return text
  if (format === 'pairs') {
    if (path.length !== 1) throw new Error('config.invalidPath')
    const name = String(path[0])
    const remaining = pairs(text)
      .filter((p) => p.name !== name)
      .map((p) => p.raw)
    const escape = (s: string) => s.replace(/[\\,=]/g, (c) => `\\${c}`)
    if (value !== undefined) remaining.push(`${escape(name)}=${escape(String(value))}`)
    return remaining.join(',')
  }
  let parent: JsonObject | JsonValue[] = document
  for (let i = 0; i < path.length - 1; i++) {
    const key = path[i]
    const child: JsonValue | undefined = Array.isArray(parent) ? parent[Number(key)] : parent[key]
    if (!isObject(child) && !Array.isArray(child)) throw new Error('config.invalidPath')
    parent = child
  }
  const key = path[path.length - 1]
  if (Array.isArray(parent)) {
    if (value === undefined) parent.splice(Number(key), 1)
    else parent[Number(key)] = value
  } else if (value === undefined) delete parent[key]
  else parent[key] = value
  return JSON.stringify(document, null, 2)
}
