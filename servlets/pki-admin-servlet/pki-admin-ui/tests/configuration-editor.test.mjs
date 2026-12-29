// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
import * as ids from '../src/components/configuration/identifiers.ts'
import * as profiles from '../src/components/configuration/profile-schema.ts'
import * as model from '../src/components/configuration/model.ts'
import * as codecs from '../src/components/configuration/codecs.ts'
import * as schemas from '../src/components/configuration/entity-schema.ts'
import * as validation from '../src/components/configuration/validation.ts'
const code = ts.transpileModule(
  readFileSync(
    new URL('../src/components/configuration/ConfigurationEditor.tsx', import.meta.url),
    'utf8',
  ),
  {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
  },
).outputText
function editor(value, extra = {}) {
  let tree,
    cursor = 0,
    props = { value, resource: 'PROFILE', type: 'xijson', ...extra }
  const slots = [],
    writes = []
  const jsx = (type, props) => ({ type, props })
  const exports = {}
  new Function('require', 'exports', code)((id) => {
    if (id === 'react')
      return {
        useEffect() {},
        useRef(initial) {
          const i = cursor++
          return (slots[i] ??= { current: initial })
        },
        useState(initial) {
          const i = cursor++
          slots[i] ??= { value: initial }
          return [
            slots[i].value,
            (v) => {
              slots[i].value = v
              render()
            },
          ]
        },
      }
    if (id === 'react/jsx-runtime') return { jsx, jsxs: jsx }
    if (id === 'antd')
      return {
        Form: { Item: Object.assign('FormItem', { useStatus: () => ({ status: extra.status }) }) },
        Button: 'Button',
        Alert: 'Alert',
        Segmented: 'Segmented',
        Tabs: 'Tabs',
        Input: { TextArea: 'TextArea' },
        Typography: { Paragraph: 'Paragraph' },
      }
    if (id === '../../i18n') return { useI18n: () => ({ t: (key) => key }) }
    if (id === './model.ts') return model
    if (id === './identifiers.ts') return ids
    if (id === './profile-schema.ts') return profiles
    if (id === './codecs.ts') return codecs
    if (id === './entity-schema.ts') return schemas
    if (id === './validation.ts') return validation
    if (id === './ConfigurationFields') return { __esModule: true, default: 'Fields' }
    if (id.endsWith('.css')) return {}
    throw new Error(id)
  }, exports)
  function render() {
    cursor = 0
    tree = exports.default({
      ...props,
      onChange: (v) => {
        writes.push(v)
        props.value = v
        render()
      },
    })
  }
  function elements(node) {
    return !node || typeof node !== 'object'
      ? []
      : [node, ...[node.props?.children].flat(Infinity).flatMap(elements)]
  }
  render()
  return {
    writes,
    all: () => elements(tree),
    find: (type) => elements(tree).find((n) => n.type === type),
  }
}
test('form and advanced editor share one value and changing mode does not rewrite configuration', () => {
  const original = '{ "certLevel":"EndEntity", "future": {"x": false} }'
  const ui = editor(original)
  ui.find('Segmented').props.onChange('raw')
  assert.equal(ui.find('TextArea').props.value, original)
  assert.deepEqual(ui.writes, [])
  ui.find('TextArea').props.onChange({ target: { value: '{"certLevel":"SubCA","extra":0}' } })
  ui.find('Segmented').props.onChange('form')
  assert.equal(ui.find('Tabs').props.items[0].children.props.value.extra, 0)
})
test('invalid raw input is retained and form mode cannot destroy it', () => {
  const ui = editor('{broken')
  assert.equal(ui.find('TextArea').props.value, '{broken')
  ui.find('Segmented').props.onChange('form')
  assert.ok(ui.find('Alert'))
  assert.equal(ui.find('TextArea').props.value, '{broken')
  assert.deepEqual(ui.writes, [])
})
test('unknown plugin remains raw; readonly editor does not enable field changes', () => {
  const unknown = editor('opaque plugin syntax', { type: 'custom' })
  assert.equal(unknown.find('TextArea').props.value, 'opaque plugin syntax')
  const readonly = editor('{}', { disabled: true })
  assert.equal(readonly.find('Tabs').props.items[0].children.props.disabled, true)
})

test('creation waits for a type instead of presenting an empty raw configuration', () => {
  const pending = editor('', { type: '' })
  assert.equal(pending.find('TextArea'), undefined)
  assert.equal(pending.find('Alert').props.message, 'Select type')
  const selected = editor('')
  assert.ok(selected.find('Tabs'))
  assert.equal(selected.find('TextArea'), undefined)
  assert.deepEqual(selected.writes, [])
})

test('software generator can explicitly restore all default key types without an empty replacement', () => {
  const ui = editor('keyspecs=RSA2048', { resource: 'KEYPAIRGEN', type: 'software' })
  ui.find('Fields').props.onChange(['keyspecs'], undefined)
  assert.deepEqual(ui.writes, ['keyspecs='])
})

test('configuration errors have no summary and submitted forms enable field-local feedback', () => {
  const fresh = editor('')
  assert.equal(fresh.find('Tabs').props.items[0].children.props.validateAll, false)
  assert.ok(
    !fresh
      .all()
      .some((node) => node.type === 'Alert' && node.props.message === 'config.validation'),
  )
  const submitted = editor('', { status: 'error' })
  assert.equal(submitted.find('Tabs').props.items[0].children.props.validateAll, true)
})

test('choosing SubCA in a new profile only fills missing common CA extensions', () => {
  const basic = {
    type: '2.5.29.19',
    required: true,
    critical: true,
    basicConstraints: { pathLen: 0 },
  }
  const extra = { type: '1.2.3.4' }
  const raw = JSON.stringify({ extensions: [extra, basic] })
  const ui = editor(raw, { creating: true })
  const setLevel = (ui, level) =>
    ui.find('Tabs').props.items[0].children.props.onChange(['certLevel'], level)
  setLevel(ui, 'SubCA')
  const expected = profiles.subCaDefaults.filter((ext) => ext.type !== 'BasicConstraints')
  assert.deepEqual(JSON.parse(ui.writes.at(-1)).extensions, [extra, basic, ...expected])
  setLevel(ui, 'EndEntity')
  assert.deepEqual(JSON.parse(ui.writes.at(-1)).extensions, [extra, basic])
  const existing = editor(raw, { creating: false })
  setLevel(existing, 'SubCA')
  assert.deepEqual(JSON.parse(existing.writes.at(-1)).extensions, [extra, basic])
})

test('SubCA registration guidance is advisory in form and raw mode', () => {
  const profile = { certLevel: 'SubCA', extensions: structuredClone(profiles.subCaDefaults) }
  const warning = (ui) =>
    ui.all().find((node) => node.props?.message === 'config.subCaSigningWarning')
  assert.equal(warning(editor(JSON.stringify(profile))), undefined)
  const usage = profile.extensions.find((e) => e.type === 'KeyUsage')
  usage.type = '2.5.29.15'
  usage.keyUsage.usages = [
    { required: ['keyCertSign'], appliesTo: ['RSA3072'] },
    { required: ['cRLSign'] },
  ]
  for (const optional of [[], ['keyCertSign']]) {
    usage.keyUsage.usages[1].optional = optional
    const text = JSON.stringify(profile)
    const ui = editor(text)
    assert.equal(warning(ui).props.type, 'warning')
    ui.find('Segmented').props.onChange('raw')
    assert.equal(warning(ui).props.type, 'warning')
    assert.deepEqual(ui.writes, [])
    assert.ok(
      !validation
        .validateConfiguration(text, profiles.profileSchema)
        .some((issue) => issue.path.startsWith('extensions')),
    )
  }
  profile.certLevel = 'EndEntity'
  assert.equal(warning(editor(JSON.stringify(profile))), undefined)
})

test('raw mode only protects selections containing secret values', () => {
  const raw = (type, resource, value) => {
    const ui = editor(value, { type, resource })
    ui.find('Segmented')?.props.onChange('raw')
    return ui.find('TextArea').props
  }
  const prevented = (props, handler, text) => {
    const selectionStart = props.value.indexOf(text)
    assert.ok(selectionStart >= 0)
    let blocked = false
    props[handler]?.({
      currentTarget: {
        value: props.value,
        selectionStart,
        selectionEnd: selectionStart + text.length,
      },
      preventDefault() {
        blocked = true
      },
    })
    return blocked
  }
  const draft = 'datasource=test,password=one\\,two,password=next,keyspecs=RSA2048'
  const pool = raw('keypool', 'KEYPAIRGEN', draft)
  const signer = raw('pkcs12', 'SIGNER', 'keystore=base64:sample,password=example')
  for (const handler of ['onCopy', 'onCut', 'onDragStart']) {
    for (const selection of [draft, 'two', 'next', 'test,password=o'])
      assert.equal(prevented(pool, handler, selection), true)
    for (const selection of ['datasource=test', 'password=', 'RSA2048'])
      assert.equal(prevented(pool, handler, selection), false)
    assert.equal(prevented(signer, handler, 'sample'), true)
    assert.equal(prevented(signer, handler, 'example'), true)
  }
  assert.equal(prevented(pool, 'onPaste', draft), false)
  const draftWithErrors = raw(
    'keypool',
    'KEYPAIRGEN',
    'datasource=test,unfinished,password=secret\\',
  )
  assert.equal(prevented(draftWithErrors, 'onCopy', 'secret'), true)
  assert.equal(prevented(draftWithErrors, 'onCopy', 'datasource=test'), false)
  assert.throws(() => codecs.parseConfiguration(draftWithErrors.value, 'pairs'), /invalidPairs/)
  assert.equal(prevented(raw('custom', 'KEYPAIRGEN', 'opaque data'), 'onCopy', 'opaque'), false)
})
