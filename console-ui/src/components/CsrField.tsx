// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import { useState } from 'react'
import { FileTextOutlined, InboxOutlined, UploadOutlined } from '@ant-design/icons'
import { Form, Input, Segmented, Space, Upload } from 'antd'
import { useI18n } from '../i18n'

type CsrValue = File | string
const maxBytes = 2 * 1024 * 1024

function CsrInput({
  id,
  value,
  onChange,
}: {
  id?: string
  value?: CsrValue
  onChange?: (value?: CsrValue) => void
}) {
  const { t } = useI18n()
  const [mode, setMode] = useState<'paste' | 'file'>('paste')
  return (
    <Space direction="vertical" style={{ width: '100%' }}>
      <Segmented<'paste' | 'file'>
        value={mode}
        options={[
          { value: 'paste', label: t('Paste PEM'), icon: <FileTextOutlined /> },
          { value: 'file', label: t('Select file'), icon: <UploadOutlined /> },
        ]}
        onChange={(next) => {
          setMode(next)
          onChange?.()
        }}
      />
      {mode === 'paste' ? (
        <Input.TextArea
          id={id}
          aria-label={t('Paste PEM')}
          value={typeof value === 'string' ? value : ''}
          placeholder={'-----BEGIN CERTIFICATE REQUEST-----\n…\n-----END CERTIFICATE REQUEST-----'}
          rows={5}
          spellCheck={false}
          style={{ fontFamily: 'monospace' }}
          onChange={(e) => onChange?.(e.target.value)}
        />
      ) : (
        <Upload.Dragger
          id={id}
          accept=".csr,.pem,.der,.p10,.req,.pkcs10,application/pkcs10"
          maxCount={1}
          fileList={value instanceof File ? [{ uid: 'csr', name: value.name }] : []}
          beforeUpload={(file) => {
            onChange?.(file)
            return Upload.LIST_IGNORE
          }}
          onRemove={() => onChange?.()}
        >
          <p className="ant-upload-drag-icon">
            <InboxOutlined />
          </p>
          <p className="ant-upload-text">{t('Click or drag a CSR file here')}</p>
          <p className="ant-upload-hint">{t('PEM or DER, up to 2 MiB')}</p>
        </Upload.Dragger>
      )}
    </Space>
  )
}

export default function CsrField() {
  const { t } = useI18n()
  return (
    <Form.Item
      name="csr"
      label={t('CSR (PEM / DER)')}
      preserve={false}
      rules={[
        { required: true, message: t('Paste a CSR or select a file') },
        {
          async validator(_, value?: CsrValue) {
            if (!value) return
            if ((typeof value === 'string' ? value.length : value.size) > maxBytes)
              throw new Error(t('Each file must be at most 2 MiB'))
            if (
              typeof value === 'string' &&
              !/^-----BEGIN CERTIFICATE REQUEST-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE REQUEST-----$/.test(
                value.trim(),
              )
            )
              throw new Error(
                t('Paste one PEM certificate request including the BEGIN and END lines'),
              )
          },
        },
      ]}
    >
      <CsrInput />
    </Form.Item>
  )
}
