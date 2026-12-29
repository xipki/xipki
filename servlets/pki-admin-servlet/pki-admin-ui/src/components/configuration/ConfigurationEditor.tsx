// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import { useEffect, useRef, useState, type ClipboardEvent, type DragEvent } from 'react'
import { Alert, Button, Form, Input, Segmented, Tabs, Typography } from 'antd'
import { useI18n } from '../../i18n'
import {
  changedConfigurationFields,
  parseConfiguration,
  selectionContainsSecret,
  updateConfiguration,
} from './codecs.ts'
import { configurationSchema } from './entity-schema.ts'
import { identifierOid } from './identifiers.ts'
import { subCaDefaults } from './profile-schema.ts'
import { needsSubCaSigningWarning, validateConfiguration } from './validation.ts'
import { isObject, type JsonObject, type ConfigPath, type JsonValue } from './model.ts'
import ConfigurationFields from './ConfigurationFields'
import './configuration.css'

interface Props {
  value?: string
  onChange?: (value: string) => void
  resource: string
  type?: string
  disabled?: boolean
  creating?: boolean
  originalValue?: string
}

export default function ConfigurationEditor({
  value = '',
  onChange,
  resource,
  type = '',
  disabled = false,
  originalValue = '',
  creating = false,
}: Props) {
  const { t } = useI18n()
  const addedDefaults = useRef<JsonObject[]>([])
  const [mode, setMode] = useState<string>('form')
  const [tab, setTab] = useState('general')
  const [focus, setFocus] = useState({ path: '', revision: 0 })
  const { status } = Form.Item.useStatus()
  const schema = configurationSchema(resource, type)
  let data: JsonObject | undefined
  if (schema) {
    try {
      data = parseConfiguration(value, schema.format)
    } catch {
      /* Keep the raw draft. */
    }
  }
  const protectSelection = (
    event: ClipboardEvent<HTMLTextAreaElement> | DragEvent<HTMLTextAreaElement>,
  ) => {
    const { value, selectionStart, selectionEnd } = event.currentTarget
    if (schema && selectionContainsSecret(value, schema, selectionStart, selectionEnd))
      event.preventDefault()
  }
  const effectiveMode = !schema || !data ? 'raw' : mode
  const issues = schema ? validateConfiguration(value, schema) : []
  useEffect(() => {
    if (status !== 'error' || !issues.length || effectiveMode !== 'form') return
    const path = issues[0].path
    setTab(
      path.startsWith('subject')
        ? 'subject'
        : path.startsWith('extensions')
          ? 'extensions'
          : path.startsWith('metadata')
            ? 'metadata'
            : 'general',
    )
    setFocus((previous) => ({ path, revision: previous.revision + 1 }))
  }, [status])
  const additional =
    data && schema
      ? Object.keys(data).filter((key) => !Object.prototype.hasOwnProperty.call(schema.fields, key))
      : []
  const update = (path: ConfigPath, next: JsonValue | undefined) => {
    if (!disabled && schema) {
      let encoded = updateConfiguration(value, schema.format, path, next)
      if (creating && resource === 'PROFILE' && path[0] === 'certLevel' && data) {
        const extensions = data.extensions ?? []
        if (Array.isArray(extensions)) {
          if (next === 'SubCA' && data.certLevel !== 'SubCA') {
            const existing = extensions
              .filter(isObject)
              .map((ext) => identifierOid(String(ext.type), 'ExtensionID'))
            addedDefaults.current = subCaDefaults.filter(
              (ext) => !existing.includes(identifierOid(String(ext.type), 'ExtensionID')),
            )
            if (addedDefaults.current.length)
              encoded = updateConfiguration(
                encoded,
                'json',
                ['extensions'],
                [...extensions, ...addedDefaults.current],
              )
          } else if (data.certLevel === 'SubCA' && next !== 'SubCA') {
            const added = addedDefaults.current.map((ext) => JSON.stringify(ext))
            const remaining = extensions.filter((ext) => !added.includes(JSON.stringify(ext)))
            if (remaining.length !== extensions.length)
              encoded = updateConfiguration(encoded, 'json', ['extensions'], remaining)
            addedDefaults.current = []
          }
        }
      }
      onChange?.(
        !encoded && resource === 'KEYPAIRGEN' && type.trim().toLowerCase() === 'software'
          ? 'keyspecs='
          : encoded,
      )
    }
  }
  let changes: string[] = []
  if (schema && data) {
    try {
      changes = changedConfigurationFields(originalValue, value, schema.format)
    } catch {
      /* Unparseable baseline: do not attempt a value or secret fallback. */
    }
  }
  const group = (keys: string[]) =>
    schema &&
    data && (
      <ConfigurationFields
        fields={Object.fromEntries(
          Object.entries(schema.fields).filter(([key]) => keys.includes(key)),
        )}
        value={data}
        onChange={update}
        disabled={disabled}
        format={schema.format}
        issues={issues}
        validateAll={status === 'error'}
        focus={focus}
      />
    )
  if (!type.trim()) return <Alert type="info" showIcon message={t('Select type')} />
  return (
    <div className="configuration-editor">
      {schema && (
        <Segmented
          value={effectiveMode}
          disabled={false}
          options={[
            { value: 'form', label: t('config.form') },
            { value: 'raw', label: t('config.raw') },
          ]}
          onChange={(next) => {
            if (next !== 'form' || data) setMode(String(next))
          }}
        />
      )}
      <Typography.Paragraph type="secondary">{t('config.editorHelp')}</Typography.Paragraph>
      {resource === 'PROFILE' && data && needsSubCaSigningWarning(data) && (
        <Alert type="warning" showIcon message={t('config.subCaSigningWarning')} />
      )}
      {!!additional.length && (
        <Alert
          type="info"
          showIcon
          message={t('config.unknownPreserved', { fields: additional.join(', ') })}
        />
      )}
      {!schema && <Alert type="info" showIcon message={t('config.pluginRaw')} />}
      {schema && !data && <Alert type="warning" showIcon message={t('config.parseFallback')} />}
      {!disabled &&
        resource === 'KEYPAIRGEN' &&
        type.trim().toLowerCase() === 'software' &&
        !value && (
          <Button onClick={() => onChange?.('keyspecs=')}>{t('config.softwareDefaults')}</Button>
        )}
      {effectiveMode === 'raw' ? (
        <Form.Item
          validateStatus={status === 'error' ? 'error' : ''}
          help={status === 'error' && issues[0] ? t(issues[0].key, issues[0].params) : undefined}
        >
          <Input.TextArea
            aria-label={t('Complete configuration')}
            value={value}
            rows={18}
            readOnly={disabled}
            spellCheck={false}
            autoComplete="off"
            onCopy={protectSelection}
            onCut={protectSelection}
            onDragStart={protectSelection}
            onChange={(event) => {
              if (!disabled) onChange?.(event.target.value)
            }}
          />
        </Form.Item>
      ) : resource === 'PROFILE' && schema ? (
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            {
              key: 'general',
              label: t('config.general'),
              children: group(
                Object.keys(schema.fields).filter(
                  (k) =>
                    ![
                      'subject',
                      'extensions',
                      'keepSubjectOrder',
                      'keepExtensionsOrder',
                      'metadata',
                    ].includes(k),
                ),
              ),
            },
            {
              key: 'subject',
              label: t('config.subject'),
              children: group(['keepSubjectOrder', 'subject']),
            },
            {
              key: 'extensions',
              label: t('config.extensions'),
              children: group(['keepExtensionsOrder', 'extensions']),
            },
            { key: 'metadata', label: t('config.metadata'), children: group(['metadata']) },
          ]}
        />
      ) : (
        schema && group(Object.keys(schema.fields))
      )}
      {!disabled && changes.length > 0 && (
        <Alert
          type="info"
          showIcon
          message={t('config.changeSummary')}
          description={
            <ul>
              {changes.map((path) => (
                <li key={path}>
                  <code>{path}</code>
                </li>
              ))}
            </ul>
          }
        />
      )}
    </div>
  )
}
