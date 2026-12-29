// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import { useI18n } from '../../i18n'
import React, { useEffect, useRef, useState } from 'react'
import {
  Table,
  Button,
  Space,
  Tag,
  Popconfirm,
  message,
  Typography,
  Modal,
  Form,
  Input,
} from 'antd'
import ConfigurationEditor from '../../components/configuration/ConfigurationEditor'
import ProfileTypeSelect from '../../components/configuration/ProfileTypeSelect'
import { configurationRule } from '../../components/configuration/form-rule'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import { profileApi } from '../../api/entities'
import { useCan } from '../../auth'
import ProfileConfLoader, { profileNameFromFile } from './ProfileConfLoader'
import { type EntityRecord, type FormValues } from '../../types/api'

const ProfileList: React.FC = () => {
  const { t } = useI18n()
  const can = useCan()
  const [data, setData] = useState<EntityRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [modalOpen, setModalOpen] = useState(false)
  const [saving, setSaving] = useState(false)
  const submitting = useRef(false)
  const [form] = Form.useForm()
  const [availability, setAvailability] = useState<{ type?: string; available: boolean }>({
    available: false,
  })
  const navigate = useNavigate()
  const selectedType = Form.useWatch('type', form)
  const typeAvailable = availability.type === selectedType && availability.available

  const fetchData = () => {
    setLoading(true)
    profileApi
      .list()
      .then((res) => setData(res.data.data || []))
      .catch(() => {})
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    fetchData()
  }, [])

  const handleAdd = async (values: FormValues) => {
    if (!typeAvailable || submitting.current) return
    submitting.current = true
    setSaving(true)
    try {
      await profileApi.create(values)
      message.success(t('Profile created'))
      setModalOpen(false)
      form.resetFields()
      fetchData()
    } catch {
      /* The API client reports the failure. Keep the draft for correction. */
    } finally {
      submitting.current = false
      setSaving(false)
    }
  }

  const handleDelete = async (name: string) => {
    await profileApi.remove(name)
    message.success(t('Profile deleted'))
    fetchData()
  }

  const columns = [
    {
      title: t('Name'),
      dataIndex: 'name',
      key: 'name',
      render: (name: string) =>
        can('PROFILE_CONFIG_READ') ? (
          <a onClick={() => navigate(`/profile/${name}`)}>{name}</a>
        ) : (
          name
        ),
    },
    { title: t('Type'), dataIndex: 'type', key: 'type' },
    {
      title: t('Status'),
      dataIndex: 'faulty',
      key: 'faulty',
      render: (faulty: boolean) => (
        <Tag color={faulty ? 'red' : 'green'}>{faulty ? t('Faulty') : t('OK')}</Tag>
      ),
    },
    {
      title: t('Actions'),
      key: 'actions',
      render: (_value: unknown, record: EntityRecord) => (
        <Space>
          {can('PROFILE_CONFIG_READ') && (
            <Button size="small" onClick={() => navigate(`/profile/${record.name}`)}>
              {t(can('PROFILE_UPDATE') ? 'Edit' : 'View public configuration')}
            </Button>
          )}
          {can('PROFILE_DELETE') && (
            <Popconfirm
              title={t('Delete this profile?')}
              onConfirm={() => handleDelete(record.name)}
            >
              <Button size="small" danger>
                {t('Delete')}
              </Button>
            </Popconfirm>
          )}
        </Space>
      ),
    },
  ]

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 16 }}>
        <Typography.Title level={4}>{t('Certificate Profiles')}</Typography.Title>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={fetchData}>
            {t('Refresh')}
          </Button>
          {can('PROFILE_CREATE') && (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setModalOpen(true)}>
              {t('Add Profile')}{' '}
            </Button>
          )}
        </Space>
      </div>

      <Table columns={columns} dataSource={data} rowKey="name" loading={loading} />

      <Modal
        title={t('Add Certificate Profile')}
        open={modalOpen}
        onCancel={() => {
          if (submitting.current) return
          setModalOpen(false)
          form.resetFields()
        }}
        confirmLoading={saving}
        closable={!saving}
        maskClosable={!saving}
        keyboard={!saving}
        cancelButtonProps={{ disabled: saving }}
        destroyOnClose
        width={1000}
        onOk={() => form.submit()}
        okButtonProps={{ disabled: saving || !typeAvailable }}
      >
        <Form form={form} layout="vertical" disabled={saving} onFinish={handleAdd}>
          <Form.Item name="name" label={t('Name')} rules={[{ required: true }]}>
            <Input placeholder={t('e.g. tls-server')} />
          </Form.Item>
          <Form.Item name="type" label={t('Type')} rules={[{ required: true }]}>
            <ProfileTypeSelect autoSelectSingle onAvailabilityChange={setAvailability} />
          </Form.Item>
          <Form.Item
            label={t('Configuration (JSON)')}
            extra={t('Enter the configuration or load it from a file.')}
          >
            <ProfileConfLoader
              onLoad={(conf, fileName) => {
                form.setFieldsValue({ conf })
                if (!form.getFieldValue('name'))
                  form.setFieldsValue({ name: profileNameFromFile(fileName) })
                void form.validateFields(['conf'])
              }}
            />
          </Form.Item>
          <Form.Item
            name="conf"
            validateTrigger={[]}
            label={t('Configuration')}
            rules={[{ required: true }, configurationRule('PROFILE', selectedType, t)]}
          >
            <ConfigurationEditor
              creating
              resource="PROFILE"
              type={selectedType}
              disabled={saving || !typeAvailable}
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}

export default ProfileList
