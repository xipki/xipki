// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'

const source = ts.transpileModule(
  readFileSync(
    new URL('../src/components/configuration/ProfileTypeSelect.tsx', import.meta.url),
    'utf8',
  ),
  {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
  },
).outputText

async function select(types, extra = {}) {
  const slots = [],
    effects = [],
    changes = [],
    availability = []
  let cursor = 0,
    dirty = true
  const props = {
    autoSelectSingle: true,
    onChange(value) {
      changes.push(value)
      props.value = value
      dirty = true
    },
    onAvailabilityChange(value) {
      availability.push(value)
    },
    ...extra,
  }
  const react = {
    useState(initial) {
      const i = cursor++
      slots[i] ??= { value: initial }
      return [
        slots[i].value,
        (value) => {
          slots[i].value = value
          dirty = true
        },
      ]
    },
    useEffect(fn, deps) {
      const i = cursor++,
        previous = slots[i]
      if (!previous || deps.some((v, n) => v !== previous.deps[n])) {
        slots[i] = { deps }
        effects.push(fn)
      }
    },
  }
  const jsx = (type, props) => ({ type, props }),
    exports = {}
  new Function('require', 'exports', source)((id) => {
    if (id === 'react') return react
    if (id === 'react/jsx-runtime') return { jsx, jsxs: jsx }
    if (id === 'antd') return { Alert: 'Alert', Button: 'Button', Select: 'Select', Space: 'Space' }
    if (id === '../../i18n') return { useI18n: () => ({ t: (key) => key }) }
    if (id === '../../api/system')
      return {
        systemApi: {
          async supportedTypes() {
            if (types instanceof Error) throw types
            return { data: { data: { certprofileTypes: types } } }
          },
        },
      }
    throw new Error(id)
  }, exports)
  for (let i = 0; i < 10; i++) {
    if (dirty) {
      dirty = false
      cursor = 0
      exports.default(props)
      while (effects.length) effects.shift()()
    }
    await new Promise((resolve) => setImmediate(resolve))
  }
  return { changes, availability }
}

test('profile creation selects the sole runtime type and enables its configuration', async () => {
  const result = await select(['xijson'])
  assert.deepEqual(result.changes, ['xijson'])
  assert.deepEqual(result.availability.at(-1), { type: 'xijson', available: true })
})

test('type discovery does not invent defaults or overwrite existing selections', async () => {
  for (const [types, props] of [
    [[], {}],
    [['xijson', 'plugin'], {}],
    [new Error('offline'), {}],
    [['xijson'], { value: 'existing-plugin' }],
    [['xijson'], { disabled: true }],
    [['xijson'], { autoSelectSingle: false }],
  ]) {
    assert.deepEqual((await select(types, props)).changes, [])
  }
})
