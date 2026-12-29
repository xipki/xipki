// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import { useI18n } from '../../i18n'
import React, { useEffect, useRef, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { Card, Button, Form, Spin, message, Typography, Space } from 'antd'
import ConfigurationEditor from '../../components/configuration/ConfigurationEditor'
import ProfileTypeSelect from '../../components/configuration/ProfileTypeSelect'
import { configurationRule } from '../../components/configuration/form-rule'
import { ArrowLeftOutlined, SaveOutlined } from '@ant-design/icons'
import { profileApi } from '../../api/entities'
import { useCan } from '../../auth'
import ProfileConfLoader from './ProfileConfLoader'
import { errorMessage, type EntityRecord, type FormValues } from '../../types/api'

const ProfileEditor: React.FC = () => {
  const { t } = useI18n()
  const can = useCan()
  const { name } = useParams<{ name: string }>()
  const identity = useRef({ name, revision: 0 })
  if (identity.current.name !== name)
    identity.current = { name, revision: identity.current.revision + 1 }
  const revision = identity.current.revision
  const alive = useRef(true)
  const currentRoute = () =>
    alive.current && identity.current.name === name && identity.current.revision === revision
  const [loadedName, setLoadedName] = useState<string>()
  const [data, setData] = useState<EntityRecord | null>(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [form] = Form.useForm()
  const [availability, setAvailability] = useState<{ type?: string; available: boolean }>({
    available: false,
  })
  const navigate = useNavigate()
  const selectedType = Form.useWatch('type', form)
  const typeAvailable = availability.type === selectedType && availability.available

  useEffect(() => {
    alive.current = true
    let active = true
    setLoadedName(name)
    setData(null)
    setAvailability({ available: false })
    setLoading(true)
    setSaving(false)
    form.resetFields()
    if (name) {
      profileApi
        .get(name)
        .then((res) => {
          if (!active || !currentRoute()) return
          const d = res.data.data
          setData(d)
          form.setFieldsValue({
            type: d.type,
            conf: typeof d.conf === 'string' ? d.conf : JSON.stringify(d.conf, null, 2),
          })
        })
        .catch(() => {})
        .finally(() => {
          if (active && currentRoute()) setLoading(false)
        })
    } else setLoading(false)
    return () => {
      active = false
      alive.current = false
    }
  }, [name])

  const handleSave = async (values: FormValues) => {
    if (!typeAvailable || !name || !currentRoute() || loadedName !== name || loading || !data)
      return
    setSaving(true)
    try {
      await profileApi.update(name, {
        type: typeof values.type === 'string' ? values.type : undefined,
        conf: typeof values.conf === 'string' ? values.conf : undefined,
      })
      if (currentRoute()) {
        message.success(t('Profile updated'))
        setData({ ...data, conf: typeof values.conf === 'string' ? values.conf : data.conf })
      }
    } catch (e: unknown) {
      if (currentRoute()) message.error(errorMessage(e, t('Update failed')))
    } finally {
      if (currentRoute()) setSaving(false)
    }
  }

  if (loading || loadedName !== name) return <Spin size="large" />
  if (!data) return <div>{t('Profile not found')}</div>

  return (
    <div>
      <Space style={{ marginBottom: 16 }}>
        <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/profile')}>
          {t('Back')}
        </Button>
      </Space>
      <Typography.Title level={4}>
        {t(can('PROFILE_UPDATE') ? 'Edit Profile:' : 'View public configuration')} {name}
      </Typography.Title>

      <Card>
        <Form
          form={form}
          layout="vertical"
          disabled={!can('PROFILE_UPDATE') || saving}
          onFinish={handleSave}
        >
          <Form.Item name="type" label={t('Type')} rules={[{ required: true }]}>
            <ProfileTypeSelect
              disabled={!can('PROFILE_UPDATE') || saving}
              onAvailabilityChange={setAvailability}
            />
          </Form.Item>
          {can('PROFILE_UPDATE') && (
            <Form.Item
              label={t('Configuration (JSON)')}
              extra={t('Enter the configuration or load it from a file.')}
            >
              <ProfileConfLoader onLoad={(conf) => form.setFieldsValue({ conf })} />
            </Form.Item>
          )}
          <Form.Item
            name="conf"
            validateTrigger={[]}
            label={t('Configuration')}
            rules={[{ required: true }, configurationRule('PROFILE', selectedType, t)]}
          >
            <ConfigurationEditor
              originalValue={data.conf || ''}
              resource="PROFILE"
              type={selectedType}
              disabled={!typeAvailable || !can('PROFILE_UPDATE') || saving}
            />
          </Form.Item>
          {can('PROFILE_UPDATE') && (
            <Form.Item>
              <Button
                type="primary"
                htmlType="submit"
                icon={<SaveOutlined />}
                loading={saving}
                disabled={!typeAvailable}
              >
                {t('Save Changes')}{' '}
              </Button>
            </Form.Item>
          )}
        </Form>
      </Card>
    </div>
  )
}

export default ProfileEditor
