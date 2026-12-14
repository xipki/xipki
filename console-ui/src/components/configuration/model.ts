// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject
export interface JsonObject {
  [key: string]: JsonValue
}
export type ConfigFormat = 'json' | 'pairs'
export type ConfigPath = (string | number)[]
export interface Field {
  kind: 'string' | 'number' | 'boolean' | 'object' | 'array' | 'map' | 'validity'
  label?: string
  help?: string
  required?: boolean
  visible?: (parent: JsonObject) => boolean
  ordered?: boolean
  options?: string[]
  custom?: boolean
  secret?: boolean
  allowEmpty?: boolean
  allowUndefinedExpiry?: boolean
  min?: number
  max?: number
  fields?: Record<string, Field>
  item?: Field
  defaultValue?: JsonValue
}
export interface ConfigSchema {
  format: ConfigFormat
  fields: Record<string, Field>
}
export const string = (options: Partial<Field> = {}): Field => ({ kind: 'string', ...options })
export const number = (options: Partial<Field> = {}): Field => ({
  kind: 'number',
  min: 0,
  max: 2147483647,
  ...options,
})
export const boolean = (options: Partial<Field> = {}): Field => ({ kind: 'boolean', ...options })
export const object = (fields: Record<string, Field>, options: Partial<Field> = {}): Field => ({
  kind: 'object',
  fields,
  ...options,
})
export const array = (item: Field, options: Partial<Field> = {}): Field => ({
  kind: 'array',
  item,
  ...options,
})
export const strings = (options?: string[], extra: Partial<Field> = {}): Field =>
  array(string({ options, custom: true }), extra)
export const choice = (options: string[], extra: Partial<Field> = {}): Field =>
  string({ options, ...extra })
export const isObject = (value: unknown): value is JsonObject =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
