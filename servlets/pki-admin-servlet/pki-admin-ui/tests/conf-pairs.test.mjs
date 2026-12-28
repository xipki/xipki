// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

import assert from 'node:assert/strict'
import test from 'node:test'
import { withConfPair } from '../src/components/conf-pairs.ts'

test('a loaded keystore replaces the keystore pair and keeps the others', () => {
  assert.equal(withConfPair('', 'keystore', 'base64:AA=='), 'keystore=base64:AA==')
  assert.equal(
    withConfPair(
      'algo=SHA256withECDSA,keystore=file:/a.p12,password=x\\,y',
      'keystore',
      'base64:AA==',
    ),
    'algo=SHA256withECDSA,password=x\\,y,keystore=base64:AA==',
  )
  assert.equal(
    withConfPair('password=pw,', 'keystore', 'base64:AA=='),
    'password=pw,keystore=base64:AA==',
  )
})
