// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import { useEffect, useRef, useState } from 'react'
import { Alert, Button, Descriptions, Input, Space, Spin, Typography, Upload } from 'antd'
import { UploadOutlined } from '@ant-design/icons'
import { configurationApi, type CertificateSummary } from '../../api/configuration'
import { useI18n } from '../../i18n'
import {
  certificateBase64,
  type CertificateInputValue,
  MAX_CERTIFICATE_BYTES,
  normalizeCertificate,
} from './certificate-input.ts'

function certificateError(error: unknown): string {
  return error instanceof Error &&
    ['config.certificateSize', 'config.singleCertificate'].includes(error.message)
    ? error.message
    : 'config.certificateError'
}

export default function CertificateInput({
  value = '',
  onChange,
  disabled = false,
}: {
  value?: CertificateInputValue
  onChange?: (value: CertificateInputValue) => void
  disabled?: boolean
}) {
  const { t } = useI18n()
  const [result, setResult] = useState<{
    source: string
    summary?: CertificateSummary
    error?: string
  }>()
  const [loading, setLoading] = useState(false)
  const [draft, setDraft] = useState('')
  const uploadRevision = useRef(0)
  useEffect(
    () => () => {
      uploadRevision.current++
    },
    [],
  )
  useEffect(() => {
    setResult(undefined)
    setLoading(false)
    if (!value || typeof value !== 'string') return
    let encoded: string
    try {
      encoded = normalizeCertificate(value)
    } catch (error) {
      setResult({ source: value, error: certificateError(error) })
      return
    }
    if (!encoded) return
    const controller = new AbortController()
    const timer = setTimeout(() => {
      setLoading(true)
      configurationApi
        .certificate(encoded, controller.signal)
        .then((response) => {
          if (!controller.signal.aborted) setResult({ source: value, summary: response.data.data })
        })
        .catch(() => {
          if (!controller.signal.aborted)
            setResult({ source: value, error: 'config.certificateError' })
        })
        .finally(() => {
          if (!controller.signal.aborted) setLoading(false)
        })
    }, 400)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [value])
  const current = result?.source === value ? result : undefined
  const summary = current?.summary
  const error = typeof value === 'object' && value ? value.error : current?.error
  const setText = (text: string) => {
    uploadRevision.current++
    try {
      const encoded = normalizeCertificate(text)
      setDraft('')
      onChange?.(encoded)
    } catch (error) {
      setDraft(text)
      onChange?.({ error: certificateError(error) })
    }
  }
  return (
    <Space direction="vertical" className="configuration-wide">
      <Typography.Text type="secondary">{t('config.certificateHelp')}</Typography.Text>
      {!disabled && (
        <Upload
          accept=".pem,.crt,.cer,.der,.c509,.cbor"
          showUploadList={false}
          beforeUpload={async (file) => {
            const request = ++uploadRevision.current
            setDraft('')
            onChange?.({ error: 'config.certificateReading' })
            try {
              if (file.size > MAX_CERTIFICATE_BYTES) throw new Error('config.certificateSize')
              const encoded = certificateBase64(new Uint8Array(await file.arrayBuffer()))
              if (request === uploadRevision.current) onChange?.(encoded)
            } catch (error) {
              if (request === uploadRevision.current) onChange?.({ error: certificateError(error) })
            }
            return Upload.LIST_IGNORE
          }}
        >
          <Button icon={<UploadOutlined />}>{t('config.importCertificate')}</Button>
        </Upload>
      )}
      <Input.TextArea
        aria-label={t('Certificate (Base64)')}
        rows={4}
        value={typeof value === 'string' ? value : draft}
        readOnly={disabled}
        maxLength={MAX_CERTIFICATE_BYTES * 2}
        spellCheck={false}
        onChange={(event) => setText(event.target.value)}
      />
      {!disabled && typeof value === 'object' && (
        <Button onClick={() => setText('')}>{t('config.unset')}</Button>
      )}
      {(loading || error === 'config.certificateReading') && <Spin size="small" />}
      {error && error !== 'config.certificateReading' && <Alert type="error" message={t(error)} />}
      {summary && (
        <Descriptions
          bordered
          size="small"
          column={1}
          items={[
            { key: 'subject', label: t('Subject'), children: summary.subject },
            { key: 'issuer', label: t('Issuer'), children: summary.issuer },
            { key: 'serial', label: t('Serial Number (hex)'), children: summary.serial },
            { key: 'before', label: t('Not Before'), children: summary.notBefore },
            { key: 'after', label: t('Not After'), children: summary.notAfter },
            { key: 'fingerprint', label: t('config.fingerprint'), children: summary.fingerprint },
          ]}
          styles={{ content: { overflowWrap: 'anywhere' } }}
        />
      )}
    </Space>
  )
}
