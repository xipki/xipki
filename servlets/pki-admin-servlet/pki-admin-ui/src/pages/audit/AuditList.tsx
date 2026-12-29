// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import { useI18n } from '../../i18n'
import React, { useEffect, useRef, useState } from 'react'
import {
  Alert,
  Button,
  DatePicker,
  Descriptions,
  Form,
  Input,
  Select,
  Space,
  Table,
  Typography,
  Tag,
  Modal,
  message,
} from 'antd'
import type { Dayjs } from 'dayjs'
import api from '../../api/client'
import { useCan } from '../../auth'
import { saveDownload } from '../../api/cert'
import './AuditList.css'

type AuditRow = {
  id: number
  event_time: number
  actor_username?: string
  action: string
  result: string
  request_path?: string
  http_method?: string
  source_ip?: string
  failure_category?: string
  duration_ms?: number
  request_id?: string
  resource_type?: string
  resource_id?: string
  details_json?: string
  permission_codes?: string
}

type Filters = {
  actor?: string
  action?: string
  result?: string
  resourceType?: string
  resourceId?: string
  range?: [Dayjs, Dayjs]
}

const AuditList: React.FC = () => {
  const { t, locale } = useI18n()
  const can = useCan()
  const [form] = Form.useForm<Filters>()
  const [exporting, setExporting] = useState(false)
  const [context, setContext] = useState<{
    items: Record<string, unknown>[]
    page: number
    hasMore: boolean
  }>()
  const [rows, setRows] = useState<AuditRow[]>([])
  const [loading, setLoading] = useState(false)
  const [page, setPage] = useState(0)
  const [hasMore, setHasMore] = useState(false)
  const [loadError, setLoadError] = useState(false)
  const contextRequest = useRef(0)
  const [filters, setFilters] = useState<Record<string, string | undefined>>({})

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setLoadError(false)
    setRows([])
    setHasMore(false)
    api
      .get('/api/audit', { params: { page, size: 50, ...filters }, signal: controller.signal })
      .then((response) => {
        if (controller.signal.aborted) return
        setRows(response.data.data.items)
        setHasMore(response.data.data.hasMore)
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setRows([])
          setHasMore(false)
          setLoadError(true)
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [page, filters])

  useEffect(
    () => () => {
      contextRequest.current++
    },
    [],
  )

  const search = ({ range, ...values }: Filters) => {
    setPage(0)
    setFilters({ ...values, from: range?.[0]?.toISOString(), to: range?.[1]?.toISOString() })
  }
  const copyableText = (value?: string | null) =>
    value ? (
      <Typography.Text copyable={{ text: value, tooltips: [t('Copy'), t('Copied')] }}>
        {value}
      </Typography.Text>
    ) : (
      <span title={t('Not recorded for this event')}>—</span>
    )
  const exportCsv = async () => {
    if (exporting) return
    setExporting(true)
    try {
      const response = await api.get('/api/audit/export', { params: filters, responseType: 'blob' })
      saveDownload(response.data, 'xipki-audit.csv')
      if (response.headers['x-export-truncated'] === 'true')
        message.warning(
          t('Export limited to 5000 events. Narrow the filters for remaining records.'),
        )
    } catch {
      /* The API client reports the export failure. */
    } finally {
      setExporting(false)
    }
  }
  const loadContext = async (page = 0) => {
    const request = ++contextRequest.current
    try {
      const response = await api.get('/api/audit/context', { params: { page } })
      if (request === contextRequest.current) setContext(response.data.data)
    } catch {
      /* The API client reports the failure. Keep the last loaded page. */
    }
  }

  return (
    <div className="audit-list">
      <div className="audit-list-header">
        <Typography.Title level={3}>{t('Operation Audit')}</Typography.Title>
        <Space>
          {can('AUDIT_EXPORT') && (
            <Button loading={exporting} onClick={() => void exportCsv()}>
              {t('Export audit CSV')}
            </Button>
          )}
          {can('AUDIT_CONTEXT_READ') && (
            <Button onClick={() => void loadContext()}>{t('Authorization context')}</Button>
          )}
        </Space>
      </div>
      <Form form={form} className="audit-filters" layout="vertical" onFinish={search}>
        <Form.Item label={t('Username')} name="actor">
          <Input placeholder={t('Username')} allowClear />
        </Form.Item>
        <Form.Item className="audit-filter-action" label={t('Action (exact match)')} name="action">
          <Input placeholder={t('Action (exact match)')} allowClear />
        </Form.Item>
        <Form.Item label={t('Result')} name="result">
          <Select
            placeholder={t('Result')}
            allowClear
            options={['SUCCESS', 'FAILURE', 'ATTEMPT'].map((value) => ({ value, label: t(value) }))}
          />
        </Form.Item>
        <Form.Item label={t('Resource type')} name="resourceType">
          <Input placeholder={t('Exact resource type')} allowClear />
        </Form.Item>
        <Form.Item label={t('Resource ID')} name="resourceId">
          <Input placeholder={t('Exact resource ID')} allowClear />
        </Form.Item>
        <Form.Item className="audit-filter-range" label={t('Time range')} name="range">
          <DatePicker.RangePicker showTime />
        </Form.Item>
        <Form.Item className="audit-filter-submit">
          <Space>
            <Button
              onClick={() => {
                form.resetFields()
                search({})
              }}
            >
              {t('Reset')}
            </Button>
            <Button htmlType="submit" type="primary">
              {t('Search')}
            </Button>
          </Space>
        </Form.Item>
      </Form>
      {loadError && (
        <Alert
          className="audit-list-alert"
          type="error"
          showIcon
          message={t('Unable to load audit events')}
          action={<Button onClick={() => setFilters({ ...filters })}>{t('Retry')}</Button>}
        />
      )}
      <Table<AuditRow>
        rowKey="id"
        loading={loading}
        dataSource={rows}
        pagination={false}
        expandable={{
          expandedRowRender: (row) => (
            <div className="audit-detail">
              <Descriptions bordered size="small" column={1}>
                <Descriptions.Item label={t('Event ID')}>{row.id}</Descriptions.Item>
                <Descriptions.Item label={t('Time')}>
                  {new Date(row.event_time).toLocaleString(locale)}
                </Descriptions.Item>
                <Descriptions.Item label={t('User')}>
                  {row.actor_username || t('anonymous')}
                </Descriptions.Item>
                <Descriptions.Item label={t('Action')}>{row.action}</Descriptions.Item>
                <Descriptions.Item label={t('Result')}>{t(row.result)}</Descriptions.Item>
                <Descriptions.Item label={t('Request ID:')}>
                  {copyableText(row.request_id)}
                </Descriptions.Item>
                <Descriptions.Item label={t('HTTP method')}>
                  {row.http_method || '—'}
                </Descriptions.Item>
                <Descriptions.Item label={t('Path')}>{row.request_path || '—'}</Descriptions.Item>
                <Descriptions.Item label={t('Source IP')}>{row.source_ip || '—'}</Descriptions.Item>
                <Descriptions.Item label={t('Resource type')}>
                  {copyableText(row.resource_type)}
                </Descriptions.Item>
                <Descriptions.Item label={t('Resource ID')}>
                  {copyableText(row.resource_id)}
                </Descriptions.Item>
                <Descriptions.Item label={t('Permissions')}>
                  {row.permission_codes || '—'}
                </Descriptions.Item>
                <Descriptions.Item label={t('Failure')}>
                  {row.failure_category || '—'}
                </Descriptions.Item>
                <Descriptions.Item label={t('Duration')}>
                  {row.duration_ms == null ? '—' : `${row.duration_ms} ms`}
                </Descriptions.Item>
              </Descriptions>
              {row.details_json && (
                <pre className="audit-detail-json">{formatDetails(row.details_json)}</pre>
              )}
            </div>
          ),
        }}
        scroll={{ x: 1500 }}
        tableLayout="fixed"
        columns={[
          {
            title: t('Time'),
            dataIndex: 'event_time',
            width: 180,
            render: (value) => new Date(value).toLocaleString(locale),
          },
          {
            title: t('User'),
            dataIndex: 'actor_username',
            width: 100,
            render: (value) => value || t('anonymous'),
          },
          { title: t('Action'), dataIndex: 'action', width: 180, ellipsis: true },
          {
            title: t('Result'),
            dataIndex: 'result',
            width: 100,
            render: (value) => (
              <Tag color={value === 'SUCCESS' ? 'green' : value === 'FAILURE' ? 'red' : 'blue'}>
                {t(value)}
              </Tag>
            ),
          },
          {
            title: t('Resource type'),
            dataIndex: 'resource_type',
            width: 160,
            ellipsis: true,
            render: (value: string | null) => value || '—',
          },
          {
            title: t('Resource ID'),
            dataIndex: 'resource_id',
            width: 250,
            render: (value: string | null) =>
              value ? (
                <Typography.Text
                  className="audit-resource"
                  ellipsis={{ tooltip: value }}
                  copyable={{ text: value, tooltips: [t('Copy'), t('Copied')] }}
                >
                  {value}
                </Typography.Text>
              ) : (
                <span title={t('Not recorded for this event')}>—</span>
              ),
          },
          {
            title: t('Permissions'),
            dataIndex: 'permission_codes',
            width: 180,
            render: (value?: string) =>
              value
                ?.split(',')
                .filter(Boolean)
                .map((code) => (
                  <Tag className="audit-permission" key={code} title={code}>
                    {t(code)}
                  </Tag>
                )),
          },
          { title: t('Failure'), dataIndex: 'failure_category', width: 130, ellipsis: true },
          {
            title: t('Duration'),
            dataIndex: 'duration_ms',
            width: 85,
            render: (value) => (value == null ? '' : `${value} ms`),
          },
        ]}
      />
      <Space className="audit-pagination">
        <Button disabled={page === 0 || loading} onClick={() => setPage(page - 1)}>
          {t('Previous')}
        </Button>
        <span>{t('Page {page}', { page: page + 1 })}</span>
        <Button disabled={!hasMore || loading} onClick={() => setPage(page + 1)}>
          {t('Next')}
        </Button>
      </Space>
      <Modal
        title={t('Authorization context')}
        open={!!context}
        onCancel={() => {
          contextRequest.current++
          setContext(undefined)
        }}
        footer={null}
        width={950}
      >
        <Typography.Paragraph>
          {t(
            'Read-only account and role scopes for audit verification. No passwords or private keys are included.',
          )}
        </Typography.Paragraph>
        <Table
          dataSource={context?.items}
          rowKey={(row) =>
            JSON.stringify([
              row.id,
              row.role_name,
              row.scope_type,
              row.ca_name,
              row.ca_fingerprint,
              row.all_profiles,
              row.profile_name,
            ])
          }
          pagination={false}
          scroll={{ x: 1000 }}
          columns={[
            { title: t('Username'), dataIndex: 'username' },
            {
              title: t('Role'),
              dataIndex: 'role_name',
              render: (value) => (value ? t(value) : t('No grants')),
            },
            {
              title: t('Scope'),
              dataIndex: 'scope_type',
              render: (value) => (value ? t(value) : '—'),
            },
            { title: t('CA'), dataIndex: 'ca_name' },
            { title: t('CA certificate fingerprint'), dataIndex: 'ca_fingerprint', ellipsis: true },
            { title: t('Profile'), dataIndex: 'profile_name' },
          ]}
        />
        <Space style={{ marginTop: 16 }}>
          <Button
            disabled={!context || context.page === 0}
            onClick={() => void loadContext(context!.page - 1)}
          >
            {t('Previous')}
          </Button>
          <Button disabled={!context?.hasMore} onClick={() => void loadContext(context!.page + 1)}>
            {t('Next')}
          </Button>
        </Space>
      </Modal>
    </div>
  )
}

export default AuditList

function formatDetails(value: string) {
  try {
    return JSON.stringify(JSON.parse(value), null, 2)
  } catch {
    return value
  }
}
