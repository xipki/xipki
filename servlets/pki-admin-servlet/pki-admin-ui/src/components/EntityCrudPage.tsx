// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import ConfigurationEditor from './configuration/ConfigurationEditor'
import CertificateInput from './configuration/CertificateInput'
import { certificateRule } from './configuration/certificate-input'
import { configurationRule } from './configuration/form-rule'
import { useI18n } from '../i18n'
import React, { useEffect, useState } from 'react'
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
  Checkbox,
  Alert,
  AutoComplete,
  Select,
  type TableColumnsType,
} from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { entityEditPayload } from '../api/entities'
import { useCan } from '../auth'
import KeystoreFileLoader from './KeystoreFileLoader'
import { withConfPair } from './conf-pairs'
import { systemApi } from '../api/system'
import { entityGuidance, type EntityResource } from './entity-guidance'
import { errorMessage, type EntityPayload, type EntityRecord, type FormValues } from '../types/api'

interface EntityCrudPageProps {
  title: string
  resource: EntityResource
  api: {
    list: () => Promise<{ data: { data?: EntityRecord[] } }>
    create: (data: EntityPayload) => Promise<unknown>
    update: (name: string, data: EntityPayload) => Promise<unknown>
    remove: (name: string) => Promise<unknown>
  }
  extraColumns?: TableColumnsType<EntityRecord>
  extraFormFields?: React.ReactNode
  showConf?: boolean
  showBase64Cert?: boolean
  extraActions?: (record: EntityRecord) => React.ReactNode
}

const EntityCrudPage: React.FC<EntityCrudPageProps> = ({
  title,
  resource,
  api,
  extraColumns = [],
  showConf = true,
  showBase64Cert = false,
  extraActions,
}) => {
  const { t } = useI18n()
  const guidance = entityGuidance[resource]
  const supportedTypeKey = guidance?.supportedTypeKey
  const [data, setData] = useState<EntityRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const [editItem, setEditItem] = useState<EntityRecord | null>(null)
  const [confModalData, setConfModalData] = useState<{ conf: string; type: string } | null>(null)
  const [typeState, setTypeState] = useState<{
    status: 'loading' | 'ready' | 'error'
    values: string[]
  }>({ status: supportedTypeKey ? 'loading' : 'ready', values: guidance?.typeOptions || [] })
  const [typeRevision, setTypeRevision] = useState(0)
  const [form] = Form.useForm()
  const replaceConf = Form.useWatch('replaceConf', form)
  const selectedType = Form.useWatch('type', form)
  const can = useCan()

  useEffect(() => {
    if (!supportedTypeKey) {
      setTypeState({ status: 'ready', values: guidance?.typeOptions || [] })
      return
    }
    let current = true
    setTypeState({ status: 'loading', values: [] })
    systemApi
      .supportedTypes()
      .then((res) => {
        const values: unknown = res.data.data?.[supportedTypeKey]
        if (
          !Array.isArray(values) ||
          !values.every((value) => typeof value === 'string' && value.trim())
        )
          throw new Error('Invalid type catalog')
        const hidden = (guidance?.hiddenTypes || []).map((type) => type.toLowerCase())
        const offered = (values as string[]).filter((type) => !hidden.includes(type.toLowerCase()))
        if (current) setTypeState({ status: 'ready', values: [...new Set(offered)] })
      })
      .catch(() => {
        if (current) setTypeState({ status: 'error', values: [] })
      })
    return () => {
      current = false
    }
  }, [resource, typeRevision])

  const fetchData = () => {
    setLoading(true)
    api
      .list()
      .then((res) => setData(res.data.data || []))
      .catch((e) => message.error(errorMessage(e, t('Could not load entities'))))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    fetchData()
  }, [])

  useEffect(() => {
    if (
      modalOpen &&
      !editItem &&
      !selectedType &&
      typeState.status === 'ready' &&
      typeState.values.length === 1
    )
      form.setFieldsValue({ type: typeState.values[0] })
  }, [modalOpen, editItem, selectedType, typeState, form])

  const openAdd = () => {
    setEditItem(null)
    form.resetFields()
    if (typeState.status === 'ready' && typeState.values.length === 1)
      form.setFieldsValue({ type: typeState.values[0] })
    setModalOpen(true)
  }

  const openEdit = (record: EntityRecord) => {
    setEditItem(record)
    form.resetFields()
    form.setFieldsValue({
      type:
        typeState.values.find((type) => type.toLowerCase() === record.type?.toLowerCase()) ||
        record.type,
      base64Cert: record.base64Cert,
      replaceConf: false,
    })
    setModalOpen(true)
  }

  const clearConfigurationOnTypeChange = (next?: string) => {
    if (selectedType?.trim().toLowerCase() !== next?.trim().toLowerCase())
      form.setFieldValue('conf', undefined)
  }
  const typeGuide = guidance?.types[selectedType?.toLowerCase()]
  const certificateRequestor = resource === 'REQUESTOR' && selectedType?.toLowerCase() === 'cert'
  const existingType = editItem?.type
  const typeOptions = typeState.values.map((value) => ({ value, label: value, disabled: false }))
  if (
    existingType &&
    !typeState.values.some((value) => value.toLowerCase() === existingType.toLowerCase())
  )
    typeOptions.push({
      value: existingType,
      label: t('{type} (existing; unavailable)', { type: existingType }),
      disabled: true,
    })
  const typeBlocked =
    !!guidance &&
    (!editItem || replaceConf) &&
    (typeState.status !== 'ready' || !typeState.values.length)

  const handleSubmit = async (values: FormValues) => {
    if (typeBlocked) return
    if (saving) return
    setSaving(true)
    try {
      const payload = entityEditPayload(values, !!editItem)
      if (editItem) {
        await api.update(editItem.name, payload)
        message.success(t('Updated successfully'))
      } else {
        await api.create(payload)
        message.success(t('Created successfully'))
      }
      setModalOpen(false)
      form.resetFields()
      setEditItem(null)
      fetchData()
    } catch (e: unknown) {
      message.error(errorMessage(e, t('Operation failed')))
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (name: string) => {
    try {
      await api.remove(name)
      message.success(t('Deleted successfully'))
      fetchData()
    } catch (e: unknown) {
      message.error(errorMessage(e, t('Delete failed')))
    }
  }

  const baseColumns: TableColumnsType<EntityRecord> = [
    { title: t('Name'), dataIndex: 'name', key: 'name', width: 200 },
    { title: t('Type'), dataIndex: 'type', key: 'type', width: 150 },
    {
      title: t('Status'),
      dataIndex: 'faulty',
      key: 'faulty',
      width: 100,
      render: (faulty: boolean) => (
        <Tag color={faulty ? 'red' : 'green'}>{faulty ? t('Faulty') : t('OK')}</Tag>
      ),
    },
    ...(showConf
      ? [
          {
            title: t('Config'),
            dataIndex: 'conf',
            key: 'conf',
            ellipsis: true,
            render: (conf: string, record: EntityRecord) =>
              conf ? (
                <a onClick={() => setConfModalData({ conf, type: record.type || '' })}>
                  {conf.substring(0, 60)}
                  {conf.length > 60 ? '...' : ''}
                </a>
              ) : (
                t('Configuration withheld; use explicit replacement to change it')
              ),
          },
        ]
      : []),
    ...extraColumns,
    {
      title: t('Actions'),
      key: 'actions',
      width: 200,
      render: (_value: unknown, record: EntityRecord) => (
        <Space>
          {extraActions?.(record)}
          {can(`${resource}_UPDATE`) && (
            <Button size="small" onClick={() => openEdit(record)}>
              {t('Edit')}
            </Button>
          )}
          {can(`${resource}_DELETE`) && (
            <Popconfirm
              title={t('Delete {name}?', { name: record.name })}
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
        <Typography.Title level={4}>{title}</Typography.Title>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={fetchData}>
            {t('Refresh')}
          </Button>
          {can(`${resource}_CREATE`) && (
            <Button type="primary" icon={<PlusOutlined />} onClick={openAdd}>
              {t('Add')}
            </Button>
          )}
        </Space>
      </div>

      <Alert
        type="info"
        showIcon
        message={t(
          'Shared definitions apply globally and can affect multiple CAs. CA associations are granted separately.',
        )}
        style={{ marginBottom: 16 }}
      />
      {guidance && (
        <Typography.Paragraph type="secondary">{t(guidance.usage)}</Typography.Paragraph>
      )}
      <Table columns={baseColumns} dataSource={data} rowKey="name" loading={loading} />

      <Modal
        title={
          editItem ? t('Edit {name}', { name: editItem.name }) : t('Add {name}', { name: title })
        }
        open={modalOpen}
        onCancel={() => {
          if (!saving) {
            setModalOpen(false)
            setEditItem(null)
            form.resetFields()
          }
        }}
        onOk={() => form.submit()}
        width={960}
        confirmLoading={saving}
        okButtonProps={{ disabled: typeBlocked }}
        closable={!saving}
        maskClosable={!saving}
        destroyOnClose
      >
        <Form form={form} layout="vertical" disabled={saving} onFinish={handleSubmit}>
          {!editItem && (
            <Form.Item name="name" label={t('Name')} rules={[{ required: true }]}>
              <Input
                placeholder={
                  guidance
                    ? t('Example: {value}', { value: guidance.nameExample })
                    : t('Enter name')
                }
              />
            </Form.Item>
          )}
          <Form.Item
            name="type"
            label={t('Type')}
            rules={[
              { required: true },
              {
                validator: (_, value) => {
                  if (
                    !guidance ||
                    (editItem && !replaceConf) ||
                    !value ||
                    typeState.values.includes(value)
                  )
                    return Promise.resolve()
                  return Promise.reject(new Error(t('Select an available type')))
                },
              },
            ]}
          >
            {guidance ? (
              <Select
                showSearch
                options={typeOptions}
                onChange={resource === 'SIGNER' ? clearConfigurationOnTypeChange : undefined}
                loading={typeState.status === 'loading'}
                placeholder={t('Select type')}
                disabled={typeState.status !== 'ready' || (!!editItem && !replaceConf)}
              />
            ) : (
              <AutoComplete
                options={['software', 'pkcs11', 'keypool'].map((value) => ({ value }))}
                placeholder={t('config.keygenTypes')}
                onChange={clearConfigurationOnTypeChange}
                disabled={!!editItem && !replaceConf}
                filterOption={(input, option) =>
                  !!option?.value.toLowerCase().includes(input.toLowerCase())
                }
              />
            )}
          </Form.Item>
          {guidance && typeState.status === 'loading' && (
            <Typography.Paragraph>{t('Loading available types…')}</Typography.Paragraph>
          )}
          {guidance && typeState.status === 'error' && (
            <Alert
              type="error"
              showIcon
              message={t('Could not load available types')}
              action={
                <Button size="small" onClick={() => setTypeRevision((value) => value + 1)}>
                  {t('Retry loading types')}
                </Button>
              }
              style={{ marginBottom: 12 }}
            />
          )}
          {guidance && typeState.status === 'ready' && !typeState.values.length && (
            <Alert
              type="info"
              message={t('No types are registered in the CA')}
              style={{ marginBottom: 12 }}
            />
          )}
          {typeGuide && (
            <div style={{ marginBottom: 16 }}>
              <Typography.Paragraph>{t(typeGuide.description)}</Typography.Paragraph>
              <Typography.Paragraph type="secondary">{t(typeGuide.note)}</Typography.Paragraph>
            </div>
          )}
          {resource === 'KEYPAIRGEN' && (
            <Alert
              type="info"
              showIcon
              message={t('config.keygenAvailability')}
              style={{ marginBottom: 12 }}
            />
          )}
          {guidance && selectedType && !typeGuide && (
            <Typography.Paragraph type="secondary">
              {t('Use the configuration format documented by this plugin.')}
            </Typography.Paragraph>
          )}
          {editItem && (
            <>
              <Alert
                type="info"
                showIcon
                message={t(
                  'Existing configuration is preserved unless you explicitly replace it. Enter the complete new configuration, including any required secrets.',
                )}
              />
              <Form.Item name="replaceConf" valuePropName="checked">
                <Checkbox>{t('Replace configuration')}</Checkbox>
              </Form.Item>
              {editItem.conf && (
                <Button
                  size="small"
                  onClick={() =>
                    setConfModalData({ conf: editItem.conf || '', type: editItem.type || '' })
                  }
                >
                  {t('View public configuration')}
                </Button>
              )}
            </>
          )}
          {(!editItem || replaceConf) &&
            resource === 'SIGNER' &&
            selectedType?.toLowerCase() === 'pkcs12' && (
              <Form.Item
                label={t('Keystore file')}
                extra={t(
                  'Sets keystore=base64:… in the configuration. Enter the password of the keystore in the configuration.',
                )}
              >
                <KeystoreFileLoader
                  accept=".p12,.pfx"
                  onLoad={(base64) => {
                    form.setFieldsValue({
                      conf: withConfPair(
                        form.getFieldValue('conf') || '',
                        'keystore',
                        'base64:' + base64,
                      ),
                    })
                    void form.validateFields(['conf'])
                  }}
                />
              </Form.Item>
            )}
          {(!editItem || replaceConf) && (
            <Form.Item
              name="conf"
              validateTrigger={[]}
              label={t('Complete configuration')}
              rules={[
                { required: !!editItem || !!guidance },
                certificateRequestor
                  ? certificateRule(t)
                  : configurationRule(resource, selectedType, t),
              ]}
            >
              {certificateRequestor ? (
                <CertificateInput disabled={saving} />
              ) : (
                <ConfigurationEditor resource={resource} type={selectedType} disabled={saving} />
              )}
            </Form.Item>
          )}
          {showBase64Cert && (
            <Form.Item
              name="base64Cert"
              label={t('Certificate (Base64)')}
              rules={[certificateRule(t)]}
            >
              <CertificateInput disabled={saving} />
            </Form.Item>
          )}
        </Form>
      </Modal>

      <Modal
        title={t('Configuration')}
        open={!!confModalData}
        onCancel={() => setConfModalData(null)}
        footer={null}
        width={960}
      >
        {resource === 'REQUESTOR' && confModalData?.type.toLowerCase() === 'cert' ? (
          <CertificateInput value={confModalData.conf} disabled />
        ) : (
          <ConfigurationEditor
            value={confModalData?.conf}
            type={confModalData?.type}
            resource={resource}
            disabled
          />
        )}
      </Modal>
    </div>
  )
}

export default EntityCrudPage
