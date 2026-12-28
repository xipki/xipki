// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import test from 'node:test'
import assert from 'node:assert/strict'
import {
  enrollmentActions,
  newIdempotencyKey,
  pemLabel,
  publicPem,
} from '../src/pages/ca/enrollment-policy.ts'
import { canUser } from '../src/access-policy.ts'
import { caForest } from '../src/pages/ca/ca-chain.ts'

test('uncertain issuance exposes reconciliation and certificate recovery without resending', () => {
  assert.deepEqual(enrollmentActions('RESULT_UNKNOWN', 'REGISTER_CA', false), [
    'reconcile',
    'certificate',
  ])
  assert.deepEqual(enrollmentActions('ISSUING', 'SIGN_ONLY', false), ['reconcile'])
  assert.deepEqual(enrollmentActions('REGISTERING', 'REGISTER_CA', true), ['reconcile'])
  assert.deepEqual(enrollmentActions('PREPARED', 'SIGN_ONLY', false), ['issue', 'cancel'])
  assert.deepEqual(enrollmentActions('CERTIFICATE_READY', 'SIGN_ONLY', true), [])
  assert.deepEqual(enrollmentActions('CERTIFICATE_READY', 'REGISTER_CA', true), ['register'])
})
test('failed issuance can be cancelled, failed registration only repeated', () => {
  assert.deepEqual(enrollmentActions('FAILED', 'SIGN_ONLY', false), ['cancel'])
  assert.deepEqual(enrollmentActions('FAILED', 'REGISTER_CA', false), ['cancel'])
  assert.deepEqual(enrollmentActions('FAILED', 'REGISTER_CA', true), ['register'])
})
test('CSR download contains base64 PEM rather than raw DER inside PEM markers', () => {
  assert.equal(
    publicPem('AQIDBA==', 'CERTIFICATE REQUEST'),
    '-----BEGIN CERTIFICATE REQUEST-----\nAQIDBA==\n-----END CERTIFICATE REQUEST-----\n',
  )
})
test('PEM label follows the certificate format: X.509 (DER) or C509 (CBOR)', () => {
  assert.equal(pemLabel('MIIBkTCB+6ADAgECAgEB', 'CERTIFICATE'), 'CERTIFICATE')
  assert.equal(pemLabel('MIIBCzCBsgIBADAQ', 'CERTIFICATE REQUEST'), 'CERTIFICATE REQUEST')
  // XiPKI pkix-cbor test vector c509-test-vectors-05/cert/ca/c509cert-t2.bin
  assert.equal(pemLabel('iwJBAQX2Gmd0hYAaazbsf2d0', 'CERTIFICATE'), 'C509 CERTIFICATE')
  assert.equal(
    pemLabel('iwJBAQX2Gmd0hYAaazbsf2d0', 'CERTIFICATE REQUEST'),
    'C509 CERTIFICATE REQUEST',
  )
})
test('CA enrollment idempotency key works without randomUUID on HTTP LAN', () => {
  const random = {
    getRandomValues(bytes) {
      bytes.set(Array.from({ length: 16 }, (_, index) => index))
      return bytes
    },
  }
  assert.equal(newIdempotencyKey(random), '000102030405060708090a0b0c0d0e0f')
})
test('CA hierarchy uses certificate fingerprints and keeps ambiguous parents as roots', () => {
  const root = { name: 'root', certificateFingerprint: 'r' }
  const sub = {
    name: 'sub',
    certificateFingerprint: 's',
    parentCertificateFingerprint: 'r',
  }
  const unknownParent = {
    name: 'unknown parent',
    certificateFingerprint: 'u',
    parentCertificateFingerprint: 'x',
  }
  assert.deepEqual(
    caForest([root, sub, unknownParent]).map((n) => [n.key, n.children.map((c) => c.key)]),
    [
      ['root', ['sub']],
      ['unknown parent', []],
    ],
  )
  assert.equal(caForest([root, { ...root, name: 'duplicate' }, sub]).length, 3)
  assert.equal(caForest([{ ...root, parentCertificateFingerprint: 's' }, sub]).length, 2)
})
test('SubCA UI respects the same profile-bound grant as the backend', () => {
  const user = {
    roles: ['SUBCA'],
    permissions: ['CA_ISSUE_SUBCA'],
    rolePermissions: { SUBCA: ['CA_ISSUE_SUBCA'] },
    bindings: [
      {
        role: 'SUBCA',
        scope: 'NAMED_CA',
        caName: 'root',
        caFingerprint: 'f',
        profiles: ['issuing'],
      },
    ],
  }
  assert.equal(
    canUser(user, 'CA_ISSUE_SUBCA', { name: 'root', certificateFingerprint: 'f' }, 'issuing'),
    true,
  )
  assert.equal(
    canUser(user, 'CA_ISSUE_SUBCA', { name: 'root', certificateFingerprint: 'f' }, 'other'),
    false,
  )
})
