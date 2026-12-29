// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
const ts = require('typescript')
const deferred = () => {
  let resolve, reject
  const promise = new Promise((a, b) => {
    resolve = a
    reject = b
  })
  return { promise, resolve, reject }
}
const response = (data) => ({ data: { data } })

// Run the real component effects and handlers; only HTTP, routing and widget boundaries are doubled.
function screen(kind) {
  let cursor = 0,
    dirty = false,
    tree,
    name = 'first'
  const slots = [],
    effects = [],
    requests = [],
    writes = []
  const form = {
    values: {},
    resetFields(fields) {
      if (!fields) this.values = {}
      else for (const key of fields) delete this.values[key]
    },
    setFieldsValue(value) {
      this.values = { ...this.values, ...value }
    },
  }
  const react = {
    useContext: () => ({}),
    useState(value) {
      const i = cursor++
      slots[i] ??= { value }
      return [
        slots[i].value,
        (value) => {
          slots[i].value = typeof value === 'function' ? value(slots[i].value) : value
          dirty = true
        },
      ]
    },
    useRef(value) {
      const i = cursor++
      return (slots[i] ??= { current: value })
    },
    useEffect(fn, deps) {
      const i = cursor++,
        old = slots[i]
      if (!old || deps.some((value, n) => value !== old.deps[n])) {
        slots[i] = { deps, cleanup: old?.cleanup }
        effects.push(() => {
          slots[i].cleanup?.()
          slots[i].cleanup = fn()
        })
      }
    },
  }
  const jsx = (type, props) => ({ type, props })
  const antd = Object.fromEntries(
    ['Alert', 'Button', 'Card', 'Tag', 'Spin', 'Tabs', 'Space', 'Popconfirm'].map((x) => [x, x]),
  )
  Object.assign(antd, {
    Descriptions: Object.assign(() => {}, { Item: 'Item' }),
    Typography: { Title: 'Title', Text: 'Text' },
    Input: { TextArea: 'TextArea' },
    Modal: 'Modal',
    Select: Object.assign(() => {}, { Option: 'Option' }),
    Form: Object.assign(() => {}, {
      Item: 'FormItem',
      useForm: () => [form],
      useWatch: (name) => form.values[name],
    }),
    message: { success() {}, error() {} },
  })
  const api = {
    list: async () => response([]),
    get(resource) {
      const request = deferred()
      requests.push({ name: resource, ...request })
      return request.promise
    },
    async restart(resource) {
      writes.push({ name: resource })
    },
    async update(resource, body) {
      writes.push({ name: resource, body })
    },
  }
  const write = (body) => {
    const request = deferred()
    writes.push({ body, ...request })
    return request.promise
  }
  const path = {
    ca: '../src/pages/ca/CaDetail.tsx',
    profile: '../src/pages/profile/ProfileEditor.tsx',
    profiles: '../src/pages/profile/ProfileList.tsx',
    enroll: '../src/pages/cert/CertEnroll.tsx',
  }[kind]
  const code = ts.transpileModule(readFileSync(new URL(path, import.meta.url), 'utf8'), {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2020,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
  }).outputText
  const exports = {}
  new Function('require', 'exports', code)((id) => {
    if (id.endsWith('/configuration/ConfigurationEditor')) return { default: 'ConfigurationEditor' }
    if (id.endsWith('/configuration/ProfileTypeSelect')) return { default: 'ProfileTypeSelect' }
    if (id.endsWith('/configuration/entity-schema')) return { configurationSchema: () => ({}) }
    if (id.endsWith('/configuration/form-rule')) return { configurationRule: () => ({}) }
    if (id === 'react') return react
    if (id === 'react/jsx-runtime') return { jsx, jsxs: jsx }
    if (id === 'react-router-dom')
      return { useParams: () => ({ name }), useNavigate: () => () => {} }
    if (id === 'antd') return antd
    if (id === '@ant-design/icons') return { ArrowLeftOutlined: 'Back', SaveOutlined: 'Save' }
    if (id === '../../i18n') return { useI18n: () => ({ t: (x) => x }) }
    if (id === '../../components/PasswordInput') return { default: 'PasswordInput' }
    if (id === '../../auth') return { useCan: () => () => true }
    if (id === '../../api/ca') return { caApi: api }
    if (id === '../../api/entities') return { profileApi: { ...api, create: write } }
    if (id === '../../api/cert')
      return {
        certApi: { enroll: write, enrollCross: write, enrollKeyDownload: write },
        csrUpload: (value) => new File([value], 'request.csr'),
      }
    if (id === '../../api/client' || id.endsWith('/CsrField')) return {}
    if (id === '../../access-policy')
      return { enrollmentOptions: () => ({ cas: [], profiles: [] }) }
    if (id === '../../types/api') return { errorMessage: (_, fallback) => fallback }
    if (['./CaConfigEditor', './CaAssociations', './CaRevoke'].includes(id)) return { default: id }
    if (id === './ProfileConfLoader') return { default: 'ProfileConfLoader' }
    if (id === '../../cert-format')
      return { useCertFormat: () => null, binaryEncoding: () => 'DER' }
    throw new Error(`Unexpected dependency ${id}`)
  }, exports)
  function render() {
    cursor = 0
    dirty = false
    tree = exports.default()
    while (effects.length) effects.shift()()
  }
  function nodes(value) {
    if (!value || typeof value !== 'object') return []
    return [
      value,
      ...[value.props?.children, ...(value.props?.items || []).map((x) => x.children)]
        .flat(Infinity)
        .flatMap(nodes),
    ]
  }
  async function flush() {
    for (let n = 0; n < 5; n++) {
      await new Promise((resolve) => setImmediate(resolve))
      if (dirty) render()
    }
  }
  render()
  return {
    requests,
    writes,
    form,
    flush,
    nodes: () => nodes(tree),
    changeName(value) {
      name = value
      render()
    },
    async load(data, index = requests.length - 1) {
      requests[index].resolve(response(data))
      await flush()
      if (kind === 'profile') {
        nodes(tree)
          .find((n) => n.props?.onAvailabilityChange)
          ?.props.onAvailabilityChange({ type: data.type, available: true })
        await flush()
      }
    },
    async fail(index = requests.length - 1) {
      requests[index].reject(new Error('unavailable'))
      await flush()
    },
    restart() {
      nodes(tree)
        .find((x) => x.type === 'Button' && x.props.children === 'Restart CA')
        ?.props.onClick()
    },
    save() {
      nodes(tree)
        .find((x) => x.props?.onFinish)
        ?.props.onFinish(form.values)
    },
  }
}

test('CA route change hides old actions and failed load cannot restore them', async () => {
  const ui = screen('ca')
  await ui.load({ name: 'first', status: 'active' })
  assert.ok(ui.nodes().some((x) => x.type === 'Button' && x.props.children === 'Restart CA'))
  ui.changeName('second')
  ui.restart()
  await ui.flush()
  assert.equal(ui.writes.length, 0)
  assert.ok(!ui.nodes().some((x) => x.type === 'Button' && x.props.children === 'Restart CA'))
  await ui.fail()
  assert.equal(ui.writes.length, 0)
  assert.ok(
    ui.nodes().some((x) => x.type === 'Alert' && x.props.message === 'CA could not be loaded'),
  )
})

test('late CA response cannot replace the current resource', async () => {
  const ui = screen('ca')
  ui.changeName('second')
  await ui.flush()
  await ui.load({ name: 'second', status: 'active' }, 1)
  await ui.load({ name: 'first', status: 'active' }, 0)
  assert.ok(
    ui.nodes().some((x) => x.type === 'Title' && x.props.children.join('') === 'CA: second'),
  )
  ui.restart()
  await ui.flush()
  assert.equal(ui.writes[0].name, 'second')
})

test('a completed old child operation cannot reload or clear a later CA route, including A to B to A', async () => {
  const ui = screen('ca')
  await ui.load({ name: 'first', status: 'active' })
  const oldSaved = ui.nodes().find((x) => x.props?.onSaved)?.props.onSaved
  assert.equal(typeof oldSaved, 'function')
  ui.changeName('second')
  await ui.flush()
  await ui.load({ name: 'second', status: 'active' })
  oldSaved()
  await ui.flush()
  assert.equal(ui.requests.length, 2, 'old child completion must not start another fetch')
  assert.ok(
    ui.nodes().some((x) => x.type === 'Title' && x.props.children.join('') === 'CA: second'),
  )
  ui.changeName('first')
  await ui.flush()
  await ui.load({ name: 'first', status: 'active' })
  oldSaved()
  await ui.flush()
  assert.equal(
    ui.requests.length,
    3,
    'returning to the same name must not revive a previous route lifetime',
  )
  assert.ok(ui.nodes().some((x) => x.type === 'Title' && x.props.children.join('') === 'CA: first'))
})

test('profile navigation clears values and ignores a submit for the previous profile', async () => {
  const ui = screen('profile')
  await ui.load({ type: 'xijson', conf: 'old configuration' })
  const oldSubmit = ui.nodes().find((x) => x.props?.onFinish).props.onFinish
  ui.changeName('second')
  await ui.flush()
  assert.deepEqual(ui.form.values, {})
  await oldSubmit({ type: 'xijson', conf: 'old configuration' })
  assert.equal(ui.writes.length, 0)
  await ui.fail()
  ui.save()
  assert.equal(ui.writes.length, 0)
})

test('late profile response cannot populate or save the wrong configuration', async () => {
  const ui = screen('profile')
  ui.changeName('second')
  await ui.flush()
  await ui.load({ type: 'xijson', conf: 'second configuration' }, 1)
  await ui.load({ type: 'xijson', conf: 'first configuration' }, 0)
  assert.equal(ui.form.values.conf, 'second configuration')
  ui.save()
  await ui.flush()
  assert.deepEqual(ui.writes, [
    { name: 'second', body: { type: 'xijson', conf: 'second configuration' } },
  ])
})

test('profile creation accepts one outstanding submit and preserves the draft after a failure', async () => {
  const ui = screen('profiles')
  const modal = () => ui.nodes().find((n) => n.type === 'Modal').props
  ui.nodes()
    .find((n) => n.type === 'Button' && n.props.type === 'primary')
    .props.onClick()
  ui.form.setFieldsValue({ name: 'first', type: 'xijson', conf: '{}' })
  ui.nodes()
    .find((n) => n.props?.onAvailabilityChange)
    .props.onAvailabilityChange({ type: 'xijson', available: true })
  await ui.flush()
  ui.save()
  ui.save()
  modal().onCancel()
  await ui.flush()
  assert.equal(ui.writes.length, 1)
  assert.equal(modal().open, true)
  assert.equal(modal().confirmLoading, true)
  ui.writes[0].reject(new Error('name already taken'))
  await ui.flush()
  assert.equal(ui.form.values.name, 'first')
  assert.equal(modal().confirmLoading, false)
  ui.form.setFieldsValue({ name: 'second' })
  ui.save()
  ui.writes[1].resolve(response(null))
  await ui.flush()
  assert.equal(modal().open, false)
  assert.deepEqual(ui.form.values, {})
})

test('cross enrollment retains public material for manual retry', async () => {
  const ui = screen('enroll')
  const crossForm = () =>
    ui
      .nodes()
      .find((n) => n.type === 'Tabs')
      .props.items.find((tab) => tab.key === 'cross').children.props.children.props
  const csr = '-----BEGIN CERTIFICATE REQUEST-----\nAQID\n-----END CERTIFICATE REQUEST-----'
  const targetCert = [{ originFileObj: new File(['certificate'], 'target.pem') }]
  ui.form.setFieldsValue({ ca: 'ca', profile: 'wrong', csr, targetCert })
  const failed = crossForm().onFinish(ui.form.values)
  ui.writes[0].reject(new Error('profile rejected'))
  await failed
  await ui.flush()
  assert.deepEqual(ui.form.values, { ca: 'ca', profile: 'wrong', csr, targetCert })
  ui.form.setFieldsValue({ profile: 'corrected' })
  const retry = crossForm().onFinish(ui.form.values)
  assert.equal(ui.writes[1].body.get('profile'), 'corrected')
  assert.equal(await ui.writes[1].body.get('csr').text(), csr)
  assert.equal(ui.writes[1].body.get('targetCert'), targetCert[0].originFileObj)
  ui.writes[1].resolve(response({ certPem: 'certificate' }))
  await retry
  assert.deepEqual(ui.form.values, { ca: 'ca', profile: 'corrected' })
})

test('a rejected key download clears its protection password', async () => {
  const ui = screen('enroll')
  const tabs = ui.nodes().find((n) => n.type === 'Tabs')
  const form = tabs.props.items.find((tab) => tab.key === 'keygen').children.props.children.props
  ui.form.setFieldsValue({
    ca: 'ca',
    profile: 'tls',
    subject: 'CN=test',
    downloadPassword: 'test-password',
  })
  const failed = form.onFinish(ui.form.values)
  ui.writes[0].reject(new Error('request rejected'))
  await failed
  assert.deepEqual(ui.form.values, { ca: 'ca', profile: 'tls', subject: 'CN=test' })
})
