// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Copyright (c) 2026 trustasia-com. All rights reserved.
// Author: palos.chen@trustasia.com

import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'

function auditPage() {
  const code = ts.transpileModule(
    readFileSync(new URL('../src/pages/audit/AuditList.tsx', import.meta.url), 'utf8'),
    {
      compilerOptions: {
        module: ts.ModuleKind.CommonJS,
        target: ts.ScriptTarget.ES2020,
        jsx: ts.JsxEmit.ReactJSX,
        esModuleInterop: true,
      },
    },
  ).outputText
  const slots = [],
    effects = [],
    requests = []
  let cursor = 0,
    dirty = false,
    tree
  const react = {
    useState(initial) {
      const index = cursor++
      slots[index] ??= { value: initial }
      return [
        slots[index].value,
        (value) => {
          slots[index].value = typeof value === 'function' ? value(slots[index].value) : value
          dirty = true
        },
      ]
    },
    useRef(initial) {
      return (slots[cursor++] ??= { current: initial })
    },
    useEffect(run, deps) {
      const index = cursor++,
        old = slots[index]
      if (!old || deps.some((value, position) => value !== old.deps[position])) {
        slots[index] = { deps, cleanup: old?.cleanup }
        effects.push(() => {
          slots[index].cleanup?.()
          slots[index].cleanup = run()
        })
      }
    },
  }
  const jsx = (type, props) => ({ type, props })
  const antd = Object.fromEntries(
    ['Alert', 'Button', 'Input', 'Select', 'Space', 'Table', 'Tag', 'Modal'].map((name) => [
      name,
      name,
    ]),
  )
  const form = { resetFields() {} }
  antd.Form = Object.assign(() => {}, { Item: 'FormItem', useForm: () => [form] })
  antd.Descriptions = Object.assign(() => {}, { Item: 'Description' })
  antd.DatePicker = { RangePicker: 'RangePicker' }
  antd.Typography = { Title: 'Title', Paragraph: 'Paragraph', Text: 'Text' }
  const exports = {}
  new Function('require', 'exports', code)((id) => {
    if (id === 'react') return react
    if (id === 'react/jsx-runtime') return { jsx, jsxs: jsx }
    if (id === 'antd') return antd
    if (id === '../../i18n') return { useI18n: () => ({ t: (value) => value, locale: 'en-US' }) }
    if (id === '../../auth') return { useCan: () => () => true }
    if (id === '../../api/cert') return { saveDownload() {} }
    if (id === './AuditList.css') return {}
    if (id === '../../api/client')
      return {
        get(path, config) {
          return new Promise((resolve, reject) => requests.push({ path, config, resolve, reject }))
        },
      }
    throw new Error('Unexpected dependency: ' + id)
  }, exports)
  const render = () => {
    cursor = 0
    dirty = false
    tree = exports.default()
    while (effects.length) effects.shift()()
  }
  const nodes = (value) =>
    Array.isArray(value)
      ? value.flatMap(nodes)
      : value && typeof value === 'object'
        ? [value, ...[value.props?.children].flat(Infinity).flatMap(nodes)]
        : []
  const all = () => nodes(tree)
  const flush = async () => {
    for (let i = 0; i < 6; i++) {
      await new Promise((done) => setImmediate(done))
      if (dirty) render()
    }
  }
  render()
  return {
    all,
    flush,
    requests,
    nodes,
    table: () => all().find((node) => node.type === 'Table').props,
    search: (values) =>
      all()
        .find((node) => node.type === antd.Form)
        .props.onFinish(values),
    button: (name) => all().find((node) => node.type === 'Button' && node.props.children === name),
    modal: () => all().find((node) => node.type === 'Modal').props,
  }
}
const response = (items, hasMore = false) => ({ data: { data: { items, page: 0, hasMore } } })

test('failed audit queries clear old results, offer retry and ignore superseded responses', async () => {
  const ui = auditPage()
  ui.requests[0].resolve(response([{ id: 1 }], true))
  await ui.flush()
  assert.equal(ui.table().dataSource.length, 1)
  ui.search({ actor: 'new-user' })
  await ui.flush()
  assert.deepEqual(ui.table().dataSource, [])
  ui.requests[1].reject(new Error('unavailable'))
  await ui.flush()
  assert.ok(ui.all().some((node) => node.type === 'Alert'))
  assert.equal(ui.button('Next').props.disabled, true)
  ui.all()
    .find((node) => node.type === 'Alert')
    .props.action.props.onClick()
  await ui.flush()
  assert.equal(ui.requests[2].config.params.actor, 'new-user')
  ui.search({ result: 'FAILURE' })
  await ui.flush()
  assert.equal(ui.requests[2].config.signal.aborted, true)
  ui.requests[3].resolve(response([{ id: 3 }]))
  await ui.flush()
  ui.requests[2].resolve(response([{ id: 2 }]))
  await ui.flush()
  assert.deepEqual(ui.table().dataSource, [{ id: 3 }])
})

test('closed authorization context cannot reopen from an earlier page response', async () => {
  const ui = auditPage()
  ui.button('Authorization context').props.onClick()
  ui.requests[1].resolve(response([], true))
  await ui.flush()
  assert.equal(ui.modal().open, true)
  ui.nodes(ui.modal().children)
    .find((node) => node.type === 'Button' && node.props.children === 'Next')
    .props.onClick()
  ui.modal().onCancel()
  await ui.flush()
  ui.requests[2].resolve(response([{ username: 'late' }]))
  await ui.flush()
  assert.equal(ui.modal().open, false)
})

test('audit detail includes request metadata and formats changes without interpreting HTML', () => {
  const ui = auditPage()
  const row = {
    id: 1,
    source_ip: '127.0.0.1',
    http_method: 'POST',
    duration_ms: 0,
    details_json: '{"before":{"name":"<script>"},"after":{"name":"new"}}',
  }
  const detail = ui.nodes(ui.table().expandable.expandedRowRender(row))
  assert.equal(detail.find((node) => node.props?.label === 'Source IP').props.children, '127.0.0.1')
  assert.equal(detail.find((node) => node.props?.label === 'Duration').props.children, '0 ms')
  assert.equal(
    detail.find((node) => node.type === 'pre').props.children,
    JSON.stringify(JSON.parse(row.details_json), null, 2),
  )
  assert.equal(
    detail.some((node) => node.props?.dangerouslySetInnerHTML),
    false,
  )
})

test('resource fields stay separate and copying retains the complete ID', () => {
  const ui = auditPage()
  const type = ui.table().columns.find((column) => column.dataIndex === 'resource_type')
  const id = ui.table().columns.find((column) => column.dataIndex === 'resource_id')
  assert.equal(type.title, 'Resource type')
  assert.equal(id.title, 'Resource ID')
  const value = 'ca=example,serial=' + 'abcdef'.repeat(40)
  assert.equal(id.render(value).props.copyable.text, value)
  assert.equal(id.render(null).props.children, '—')
  assert.equal(id.render('').props.copyable, undefined)
  const detail = ui.nodes(
    ui.table().expandable.expandedRowRender({
      id: 12,
      event_time: 0,
      action: 'POST /api/cert/enroll',
      result: 'SUCCESS',
      resource_type: 'cert',
      resource_id: value,
    }),
  )
  assert.equal(
    detail.find((node) => node.props?.label === 'Resource ID').props.children.props.copyable.text,
    value,
  )
  assert.equal(
    detail.find((node) => node.props?.label === 'Resource type').props.children.props.children,
    'cert',
  )
})

test('resource filters apply to both query and export, and reset clears them', async () => {
  const ui = auditPage()
  ui.search({ resourceType: 'cert', resourceId: 'ca=test,serial=123' })
  await ui.flush()
  assert.equal(ui.requests[1].config.params.resourceType, 'cert')
  assert.equal(ui.requests[1].config.params.resourceId, 'ca=test,serial=123')
  ui.button('Export audit CSV').props.onClick()
  await ui.flush()
  assert.equal(ui.requests[2].path, '/api/audit/export')
  assert.equal(ui.requests[2].config.params.resourceType, 'cert')
  assert.equal(ui.requests[2].config.params.resourceId, 'ca=test,serial=123')
  ui.requests[2].resolve({ data: '', headers: {} })
  await ui.flush()
  ui.button('Reset').props.onClick()
  await ui.flush()
  assert.equal(ui.requests[3].config.params.resourceType, undefined)
  assert.equal(ui.requests[3].config.params.resourceId, undefined)
  assert.equal(ui.requests[3].config.params.page, 0)
})
