// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

function sources(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name)
    return entry.isDirectory() ? sources(path) : /\.tsx?$/.test(entry.name) ? [path] : []
  })
}

test('password fields block copy, cut and drag-out but allow paste', () => {
  const component = readFileSync('src/components/PasswordInput.tsx', 'utf8')
  for (const handler of ['onCopy={block}', 'onCut={block}', 'onDragStart={block}']) {
    assert.ok(component.includes(handler), handler)
  }
  assert.ok(!component.includes('onPaste'))
  const bypassing = sources('src').filter(
    (file) =>
      !file.endsWith('PasswordInput.tsx') &&
      /Input\.Password|type=["']password["']/.test(readFileSync(file, 'utf8')),
  )
  assert.deepEqual(bypassing, [], 'use components/PasswordInput for password fields')
})
