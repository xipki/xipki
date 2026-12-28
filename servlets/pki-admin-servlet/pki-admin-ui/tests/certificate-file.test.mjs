// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import ts from 'typescript'

const source = readFileSync(
  new URL('../src/components/CertificateFileLoader.tsx', import.meta.url),
  'utf8',
)
const code = ts.transpileModule(source, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2020,
    jsx: ts.JsxEmit.ReactJSX,
  },
}).outputText
const exports = {}
new Function('require', 'exports', code)(() => ({}), exports)
const { certificateText } = exports

test('a PEM certificate file is kept as text, a binary one becomes Base64', () => {
  const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'
  assert.equal(certificateText(new TextEncoder().encode('\n' + pem)), pem.trim())
  // X.509 DER starts with 0x30, C509 (CBOR) e.g. with 0x8b
  assert.equal(certificateText(new Uint8Array([0x30, 0x82, 0x01])), 'MIIB')
  assert.equal(certificateText(new Uint8Array([0x8b, 0x02, 0xff])), 'iwL/')
})
