// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import { useEffect, useState } from 'react'
import { Alert, Button, Select, Space } from 'antd'
import { systemApi } from '../../api/system'
import { useI18n } from '../../i18n'

export default function ProfileTypeSelect({
  value,
  onChange,
  disabled,
  autoSelectSingle = false,
  onAvailabilityChange,
}: {
  value?: string
  onChange?: (value: string) => void
  disabled?: boolean
  autoSelectSingle?: boolean
  onAvailabilityChange?: (state: { type?: string; available: boolean }) => void
}) {
  const { t } = useI18n()
  const [types, setTypes] = useState<string[]>([])
  const [status, setStatus] = useState<'loading' | 'ready' | 'error'>('loading')
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    let active = true
    setStatus('loading')
    systemApi
      .supportedTypes()
      .then((response) => {
        const result: unknown = response.data.data?.certprofileTypes
        if (!Array.isArray(result) || !result.every((v) => typeof v === 'string' && v.trim()))
          throw new Error('Invalid profile type catalog')
        if (active) {
          setTypes([...new Set(result as string[])])
          setStatus('ready')
        }
      })
      .catch(() => {
        if (active) setStatus('error')
      })
    return () => {
      active = false
    }
  }, [revision])
  useEffect(() => {
    if (autoSelectSingle && !disabled && !value && status === 'ready' && types.length === 1)
      onChange?.(types[0])
  }, [status, types, value, autoSelectSingle, disabled, onChange])
  useEffect(() => {
    onAvailabilityChange?.({
      type: value,
      available:
        status === 'ready' &&
        !!value &&
        types.some((type) => type.toLowerCase() === value.toLowerCase()),
    })
  }, [status, types, value, onAvailabilityChange])
  const options = types.map((type) => ({ value: type, label: type, disabled: false }))
  if (value && !types.some((type) => type.toLowerCase() === value.toLowerCase()))
    options.push({
      value,
      label: t('{type} (existing; unavailable)', { type: value }),
      disabled: true,
    })
  return (
    <Space direction="vertical" style={{ width: '100%' }}>
      <Select
        aria-label={t('Type')}
        style={{ width: '100%' }}
        value={value}
        onChange={onChange}
        options={options}
        loading={status === 'loading'}
        disabled={disabled || status !== 'ready'}
        placeholder={t('Select type')}
      />
      {status === 'error' && (
        <Alert
          type="error"
          message={t('Could not load available types')}
          action={
            <Button onClick={() => setRevision((n) => n + 1)}>{t('Retry loading types')}</Button>
          }
        />
      )}
      {status === 'ready' && !types.length && (
        <Alert type="info" message={t('No types are registered in the CA')} />
      )}
    </Space>
  )
}
