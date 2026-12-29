// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
import * as model from '../src/components/configuration/model.ts'
import * as codecs from '../src/components/configuration/codecs.ts'
import * as validity from '../src/components/configuration/validity.ts'
import * as identifiers from '../src/components/configuration/identifiers.ts'
import * as extensions from '../src/components/configuration/extension-schema.ts'
import { configurationSchema } from '../src/components/configuration/entity-schema.ts'
import { profileSchema } from '../src/components/configuration/profile-schema.ts'
import { validateConfiguration } from '../src/components/configuration/validation.ts'

const code = ts.transpileModule(
  readFileSync(
    new URL('../src/components/configuration/ConfigurationFields.tsx', import.meta.url),
    'utf8',
  ),
  {
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
  },
).outputText
const jsx = (type, props) => ({ type, props })
const exports = {}
const defaultState = (value) => [value, () => {}]
let stateHook = defaultState
new Function('require', 'exports', code)((id) => {
  if (id === 'react')
    return {
      useId: () => 'id',
      useRef: (value) => ({ current: value }),
      useState: (value) => stateHook(value),
      useEffect: () => {},
    }
  if (id === 'react/jsx-runtime') return { jsx, jsxs: jsx, Fragment: 'Fragment' }
  if (id === '../PasswordInput') return { default: 'Password' }
  if (id === 'antd')
    return {
      Alert: 'Alert',
      Button: 'Button',
      Collapse: 'Collapse',
      Select: 'Select',
      Checkbox: Object.assign(function Checkbox() {}, { Group: 'CheckboxGroup' }),
      InputNumber: 'Number',
      Form: { Item: 'FormItem' },
      Input: Object.assign(function Input() {}, { Password: 'Password' }),
      Space: Object.assign(function Space() {}, { Compact: 'Compact' }),
      Typography: { Text: 'Text', Paragraph: 'Paragraph' },
    }
  if (id === '@ant-design/icons') return {}
  if (id === '../../i18n') return { useI18n: () => ({ t: (key) => key }) }
  if (id === './model.ts') return model
  if (id === './codecs.ts') return codecs
  if (id === './validity.ts') return validity
  if (id === './identifiers.ts') return identifiers
  if (id === './extension-schema.ts') return extensions
  if (id === './focus-field.ts') return { focusConfigurationField: () => {} }
  throw new Error(id)
}, exports)
function nodes(node) {
  return !node || typeof node !== 'object'
    ? []
    : [
        node,
        ...[node.props?.children, ...(node.props?.items || []).map((item) => item.children)]
          .flat(Infinity)
          .flatMap(nodes),
      ]
}
function fieldControl(field, value) {
  const root = exports.default({
    fields: { validity: field },
    value: { validity: value },
    disabled: false,
    format: 'json',
    onChange() {},
  })
  const child = nodes(root).find((n) => n.type?.name === 'ConfigField')
  return child.type(child.props)
}
test('only profile validity offers undefined expiry; private key period does not', () => {
  for (const [field, allowed] of [
    [profileSchema.fields.validity, true],
    [extensions.extensionFields.privateKeyUsagePeriod.fields.validity, false],
  ]) {
    const control = nodes(fieldControl(field, '2w')).find((n) => n.type?.name === 'ValidityField')
    const select = nodes(control.type(control.props)).find((n) => n.type === 'Select')
    assert.equal(
      select.props.options.some((o) => o.value === 'unlimited'),
      allowed,
    )
    assert.equal(select.props.value, 'w')
  }
})
test('change summaries expose names but no configuration secrets or certificate contents', () => {
  assert.deepEqual(
    codecs.changedConfigurationFields(
      'password=old,keystore=base64:AAAA',
      'password=new,keystore=base64:BBBB',
      'pairs',
    ),
    ['password', 'keystore'],
  )
})

test('custom choices can replace an existing value without clearing it first', () => {
  const select = nodes(
    fieldControl({ kind: 'string', options: ['current', 'midnight'], custom: true }, 'current'),
  ).find((n) => n.type === 'Select')
  assert.equal(select.props.maxCount, undefined)
  assert.deepEqual(select.props.value, ['current'])
  assert.ok(select.props.options.some((option) => option.value === 'midnight'))
})

test('key generators retain every selected specification and accept existing delimiters', () => {
  const original = 'module=default,slot=0,keyspecs=RSA3072:P256\tCUSTOM P384'
  let updated
  const root = exports.default({
    fields: configurationSchema('KEYPAIRGEN', 'pkcs11').fields,
    value: codecs.parseConfiguration(original, 'pairs'),
    format: 'pairs',
    disabled: false,
    onChange(path, value) {
      updated = codecs.updateConfiguration(original, 'pairs', path, value)
    },
  })
  const field = nodes(root).find((node) => node.props?.name === 'keyspecs')
  const select = nodes(field.type(field.props)).find((node) => node.type === 'Select')
  assert.equal(select.props.mode, 'tags')
  assert.deepEqual(select.props.value, ['RSA3072', 'P256', 'CUSTOM', 'P384'])
  select.props.onChange([...select.props.value, 'RSA4096'])
  assert.equal(updated, 'module=default,slot=0,keyspecs=RSA3072:P256:CUSTOM:P384:RSA4096')
  select.props.onChange([])
  assert.equal(updated, 'module=default,slot=0')
})

test('profile maxSize accepts the full signed integer range and rejects overflow', () => {
  const template = {
    certLevel: 'EndEntity',
    validity: '1y',
    notBeforeTime: 'current',
    subject: [],
    extensions: [],
  }
  const check = (maxSize) =>
    validateConfiguration(JSON.stringify({ ...template, maxSize }), profileSchema)
  for (const size of [-2147483648, -1, 0, 8400, 2147483647]) assert.deepEqual(check(size), [])
  for (const size of [-2147483649, 2147483648]) {
    assert.deepEqual(check(size), [{ path: 'maxSize', key: 'config.numberRange' }])
  }
})

test('finite multi-select fields use visible checkboxes and preserve custom values', () => {
  const field = profileSchema.fields.keyAlgorithms
  let changed
  const root = exports.default({
    fields: { keyAlgorithms: field },
    value: { keyAlgorithms: ['RSA2048', 'CUSTOM-KEY'] },
    disabled: false,
    format: 'json',
    onChange(path, value) {
      changed = value
    },
  })
  const config = nodes(root).find((n) => n.type?.name === 'ConfigField')
  const array = nodes(config.type(config.props)).find((n) => n.type?.name === 'ArrayField')
  const checkboxOptions = nodes(array.type(array.props)).find(
    (node) => node.type?.name === 'CheckboxOptions',
  )
  const rendered = nodes(checkboxOptions.type(checkboxOptions.props))
  const group = rendered.find((n) => n.type === 'CheckboxGroup')
  const custom = rendered.find((n) => n.type === 'Select')
  const selectAll = rendered.find((n) => n.type?.name === 'Checkbox')
  assert.ok(group)
  assert.equal(group.props.options.length, field.item.options.length)
  assert.deepEqual(group.props.value, ['RSA2048'])
  assert.deepEqual(custom.props.value, ['CUSTOM-KEY'])
  assert.equal(selectAll.props.indeterminate, true)
  selectAll.props.onChange({ target: { checked: true } })
  assert.ok(changed.includes('CUSTOM-KEY'))
  assert.equal(changed.length, field.item.options.length + 1)
})

test('signature algorithms can be moved without replacing a preferred algorithm', () => {
  let changed
  const root = exports.default({
    fields: { signatureAlgorithms: profileSchema.fields.signatureAlgorithms },
    value: { signatureAlgorithms: ['SHA384WITHRSA', 'SHA256WITHRSA'] },
    disabled: false,
    format: 'json',
    onChange(_path, value) {
      changed = value
    },
  })
  const config = nodes(root).find((n) => n.type?.name === 'ConfigField')
  const array = nodes(config.type(config.props)).find((n) => n.type?.name === 'ArrayField')
  const moveDown = nodes(array.type(array.props)).find(
    (n) => n.props?.['aria-label'] === 'config.moveDown',
  )
  moveDown.props.onClick()
  assert.deepEqual(changed, ['SHA256WITHRSA', 'SHA384WITHRSA'])
})

test('clearing the duration amount preserves its unit when entering a replacement amount', () => {
  const field = nodes(fieldControl(profileSchema.fields.validity, '7w')).find(
    (n) => n.type?.name === 'ValidityField',
  )
  let saved, changed
  stateHook = (initial) => [
    saved ?? initial,
    (next) => {
      saved = next
    },
  ]
  try {
    const render = (value) =>
      field.type({
        ...field.props,
        value,
        onChange: (next) => {
          changed = next
        },
      })
    nodes(render('7w'))
      .find((n) => n.type === 'Number')
      .props.onChange(null)
    assert.equal(changed, undefined)
    const blank = render(undefined)
    assert.equal(nodes(blank).find((n) => n.type === 'Select').props.value, 'w')
    nodes(blank)
      .find((n) => n.type === 'Number')
      .props.onChange(8)
    assert.equal(changed, '8w')
  } finally {
    stateHook = defaultState
  }
})

test('empty numeric entries render blank and object rows provide their own validation target', () => {
  const number = nodes(fieldControl({ kind: 'number' }, '')).find((n) => n.type === 'Number')
  assert.equal(number.props.value, null)
  const root = exports.default({
    fields: { subject: profileSchema.fields.subject },
    value: { subject: [{ type: 'CN', minOccurs: 2, maxOccurs: 1 }] },
    disabled: false,
    format: 'json',
    onChange() {},
    issues: [{ path: 'subject[0]', key: 'config.occurrence' }],
    validateAll: true,
    focus: { path: 'subject[0]', revision: 1 },
  })
  const field = nodes(root).find((n) => n.type?.name === 'ConfigField')
  const array = nodes(field.type(field.props)).find((n) => n.type?.name === 'ArrayField')
  const row = nodes(array.type(array.props)).find((n) => n.type?.name === 'ConfigField')
  assert.deepEqual(row?.props.path, ['subject', 0])
  assert.ok(
    nodes(row.type(row.props)).some(
      (n) => n.type === 'Alert' && n.props.message === 'config.occurrence',
    ),
  )
})

test('required fields stay neutral until blur or submission and clear errors when corrected', () => {
  const root = exports.default({
    fields: { name: { kind: 'string', required: true } },
    value: {},
    disabled: false,
    format: 'json',
    onChange() {},
    issues: [{ path: 'name', key: 'config.required' }],
  })
  const field = nodes(root).find((n) => n.type?.name === 'ConfigField')
  const slots = []
  let cursor = 0
  stateHook = (initial) => {
    const i = cursor++
    if (!(i in slots)) slots[i] = initial
    return [
      slots[i],
      (next) => {
        slots[i] = next
      },
    ]
  }
  const render = (extra) => {
    cursor = 0
    return field.type({ ...field.props, ...extra })
  }
  try {
    const untouched = render()
    const item = nodes(untouched).find((n) => n.type === 'FormItem')
    assert.equal(item.props.required, true)
    assert.notEqual(item.props.validateStatus, 'error')
    assert.equal(item.props.help, undefined)
    untouched.props.onBlur({ currentTarget: { contains: () => false }, relatedTarget: null })
    assert.equal(nodes(render()).find((n) => n.type === 'FormItem').props.help, 'config.required')
    assert.equal(
      nodes(render({ issues: [] })).find((n) => n.type === 'FormItem').props.help,
      undefined,
    )
    slots.length = 0
    assert.equal(
      nodes(render({ validateAll: true })).find((n) => n.type === 'FormItem').props.help,
      'config.required',
    )
  } finally {
    stateHook = defaultState
  }
})
