// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { csrRule } from '../src/components/csr-input.ts'

const fixture = (path) => readFileSync(new URL('../../../../' + path, import.meta.url))
const der = fixture('pkix/src/test/resources/keycerts/tls2.csr')
const cbor = fixture(
  'pkix-cbor/src/test/resources/c509-test-vectors-05/csr/8byte-id/c509csr-t2.bin',
)
const validate = (value) => csrRule((key) => key).validator(null, value)
const upload = (content) => new File([content], 'request.csr')
const pem = (label, bytes) =>
  `-----BEGIN ${label}-----\r\n${bytes.toString('base64')}\r\n-----END ${label}-----`
const request = pem('CERTIFICATE REQUEST', der)

test('accepts binary and PEM requests without relying on the file extension', async () => {
  for (const [label, data] of [
    ['CERTIFICATE REQUEST', der],
    ['NEW CERTIFICATE REQUEST', der],
    ['C509 CERTIFICATE REQUEST', cbor],
  ]) {
    await validate(upload(data))
    await validate(upload(data.toString('base64')))
    await validate(upload(pem(label, data)))
    await validate('  ' + pem(label, data) + '\n')
  }
})

test('rejects private key labels, mixed or repeated PEM blocks and empty input', async () => {
  const key = pem('PRIVATE KEY', Buffer.from('example'))
  for (const text of [
    key,
    key + '\n' + request,
    request + '\n' + key,
    request + request,
    pem('CERTIFICATE', der),
    request.replace('END CERTIFICATE', 'END C509 CERTIFICATE'),
    '  ',
  ]) {
    await assert.rejects(validate(text), /CSR/)
    await assert.rejects(validate(upload(text)), /CSR/)
  }
  await assert.rejects(validate(upload('')), /CSR/)
})

test('rejects other DER objects, oversized and unreadable files before submission', async () => {
  const certificate = fixture('pkix/src/test/resources/keycerts/tls2.crt')
  await assert.rejects(validate(upload(certificate)), /CSR/)
  await assert.rejects(validate(pem('CERTIFICATE REQUEST', certificate)), /CSR/)
  await assert.rejects(validate(upload(new Uint8Array([0x30, 3, 2, 1, 0]))), /CSR/)
  await assert.rejects(validate(upload(new Uint8Array(2 * 1024 * 1024 + 1))), /2 MiB/)
  const unreadable = upload(der)
  unreadable.arrayBuffer = async () => {
    throw new Error('read failed')
  }
  await assert.rejects(validate(unreadable), /Unable to read/)
})
