// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import { useEffect, useId, useRef, useState, type FocusEvent } from 'react'
import {
  Alert,
  Button,
  Checkbox,
  Collapse,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Typography,
} from 'antd'
import { ArrowDownOutlined, ArrowUpOutlined, DeleteOutlined, PlusOutlined } from '@ant-design/icons'
import PasswordInput from '../PasswordInput'
import { configPath } from './codecs.ts'
import { focusConfigurationField } from './focus-field.ts'
import type { ConfigIssue } from './validation.ts'
import { duration, undefinedExpiry } from './validity.ts'
import { identifierLabel } from './identifiers.ts'
import { extensionSettings } from './extension-schema.ts'
import { useI18n } from '../../i18n'
import {
  isObject,
  type ConfigFormat,
  type ConfigPath,
  type Field,
  type JsonObject,
  type JsonValue,
} from './model.ts'

interface Props {
  fields: Record<string, Field>
  value: JsonObject
  path?: ConfigPath
  onChange: (path: ConfigPath, value: JsonValue | undefined) => void
  disabled: boolean
  format: ConfigFormat
  validateAll?: boolean
  issues?: ConfigIssue[]
  focus?: { path: string; revision: number }
}
const emptyValue = (field: Field): JsonValue =>
  field.defaultValue ??
  (field.kind === 'object' || field.kind === 'map' ? {} : field.kind === 'array' ? [] : '')

export default function ConfigurationFields({ fields, value, path = [], ...rest }: Props) {
  const { t } = useI18n()
  const unknown = Object.keys(value).filter(
    (key) => !Object.prototype.hasOwnProperty.call(fields, key),
  )
  const settings =
    path.length === 2 && path[0] === 'extensions' && typeof value.type === 'string'
      ? extensionSettings(value.type)
      : undefined
  const nested = Object.entries(fields).filter(
    ([key, f]) =>
      f.kind === 'object' && (!settings || settings.includes(key) || value[key] != null),
  )
  return (
    <div className="configuration-fields">
      {Object.entries(fields)
        .filter(([, f]) => f.kind !== 'object' && (!f.visible || f.visible(value)))
        .map(([key, field]) => (
          <ConfigField
            key={key}
            field={field}
            name={key}
            value={value[key]}
            path={[...path, key]}
            {...rest}
          />
        ))}
      {nested
        .filter(([key, field]) => value[key] != null || field.required)
        .map(([key, field]) => (
          <ConfigField
            key={key}
            field={field}
            name={key}
            value={value[key]}
            path={[...path, key]}
            {...rest}
          />
        ))}
      {nested.some(([key, field]) => value[key] == null && !field.required) && (
        <Select
          className="configuration-add"
          aria-label={t('config.addSettings')}
          placeholder={t('config.addSettings')}
          showSearch
          optionFilterProp="label"
          value={undefined}
          disabled={rest.disabled}
          options={nested
            .filter(([key, field]) => value[key] == null && !field.required)
            .map(([key]) => ({ value: key, label: t(`config.field.${key}`) }))}
          onChange={(key) => {
            if (typeof key === 'string') rest.onChange([...path, key], {})
          }}
        />
      )}
      {!!unknown.length && path.length > 0 && (
        <Typography.Paragraph type="secondary">
          {t('config.unknownPreserved', { fields: unknown.join(', ') })}
        </Typography.Paragraph>
      )}
    </div>
  )
}

interface FieldProps extends Omit<Props, 'fields' | 'value' | 'path'> {
  field: Field
  name: string
  path: ConfigPath
  value: JsonValue | undefined
}

function ConfigField({
  field,
  name,
  value,
  path,
  onChange,
  disabled,
  format,
  issues,
  validateAll,
  focus,
}: FieldProps) {
  const { t } = useI18n()
  const id = useId()
  const element = useRef<HTMLDivElement>(null)
  const [expanded, setExpanded] = useState(true)
  const location = configPath(path)
  const [touched, setTouched] = useState(false)
  const issue =
    !disabled && (touched || validateAll)
      ? issues?.find((item) => item.path === location)
      : undefined
  const onBlur = (event: FocusEvent<HTMLDivElement>) => {
    if (!event.currentTarget.contains(event.relatedTarget)) setTouched(true)
  }
  useEffect(() => {
    if (!focus?.path) return
    if (focus.path.startsWith(location)) setExpanded(true)
    if (focus.path !== location) return
    const frame = requestAnimationFrame(() => focusConfigurationField(element.current))
    return () => cancelAnimationFrame(frame)
  }, [focus, location])
  const label = t(field.label || `config.field.${name}`)
  const help = t(field.help || `config.help.${name}`)
  const change = (next: JsonValue | undefined) => {
    if (!disabled) onChange(path, next)
  }
  const basic = { id, disabled, 'aria-label': label }
  const complex = ['array', 'object', 'map'].includes(field.kind)
  let control
  if (field.kind === 'object')
    control = isObject(value) ? (
      <ConfigurationFields
        fields={field.fields || {}}
        value={value}
        path={path}
        onChange={onChange}
        disabled={disabled}
        format={format}
        issues={issues}
        validateAll={validateAll}
        focus={focus}
      />
    ) : value == null ? (
      <Button disabled={disabled} onClick={() => change({})}>
        {t('config.addSettings')}
      </Button>
    ) : (
      <Typography.Text type="warning">{t('config.objectRequired')}</Typography.Text>
    )
  else if (field.kind === 'map')
    control = <MapField value={value} onChange={change} disabled={disabled} />
  else if (field.kind === 'array')
    control = (
      <ArrayField
        value={value}
        field={field}
        name={name}
        path={path}
        onChange={onChange}
        disabled={disabled}
        format={format}
        issues={issues}
        validateAll={validateAll}
        focus={focus}
      />
    )
  else if (field.kind === 'boolean')
    control = (
      <Select
        {...basic}
        allowClear
        placeholder={t('config.unspecified')}
        value={value == null ? undefined : String(value).toLowerCase()}
        options={[
          { value: 'true', label: t('Yes') },
          { value: 'false', label: t('No') },
        ]}
        onChange={(next) =>
          change(next == null ? undefined : format === 'pairs' ? next : next === 'true')
        }
      />
    )
  else if (field.kind === 'number')
    control = (
      <InputNumber
        {...basic}
        precision={0}
        min={field.min}
        max={field.max}
        value={value == null || value === '' ? null : Number(value)}
        placeholder={t('config.unspecified')}
        onChange={(next) =>
          change(next == null ? undefined : format === 'pairs' ? String(next) : next)
        }
      />
    )
  else if (field.kind === 'validity')
    control = (
      <ValidityField
        value={value}
        onChange={change}
        disabled={disabled}
        label={label}
        allowUndefinedExpiry={field.allowUndefinedExpiry}
      />
    )
  else if (format === 'pairs' && name === 'keyspecs')
    control = (
      <Select<string[]>
        {...basic}
        mode="tags"
        allowClear
        tokenSeparators={[':', ' ', '\t']}
        value={typeof value === 'string' ? value.split(/[: \t]+/).filter(Boolean) : []}
        options={field.options?.map((spec) => ({ value: spec, label: spec }))}
        placeholder={t('config.selectOrEnter')}
        onChange={(specs) => change(specs.length ? specs.join(':') : undefined)}
      />
    )
  else if (field.options)
    control = (
      <Select
        {...basic}
        showSearch
        allowClear
        mode={field.custom ? 'tags' : undefined}
        value={
          field.custom
            ? value == null
              ? []
              : [String(value)]
            : value == null
              ? undefined
              : String(value)
        }
        placeholder={t(field.custom ? 'config.selectOrEnter' : 'config.unspecified')}
        options={[
          ...new Set([...field.options, ...(typeof value === 'string' ? [value] : [])]),
        ].map((v) => ({ value: v, label: identifierLabel(v) }))}
        onChange={(next) => change(Array.isArray(next) ? next[next.length - 1] : next)}
      />
    )
  else if (field.secret)
    control = (
      <PasswordInput
        {...basic}
        autoComplete="new-password"
        value={typeof value === 'string' ? value : ''}
        onChange={(event) => change(event.target.value)}
      />
    )
  else
    control = (
      <Input
        {...basic}
        value={typeof value === 'string' ? value : ''}
        autoComplete="off"
        onChange={(event) => change(event.target.value)}
      />
    )
  const reset = value !== undefined && !field.required && (
    <Button type="text" size="small" disabled={disabled} onClick={() => change(undefined)}>
      {t('config.unset')}
    </Button>
  )
  if (field.kind === 'object' && typeof path[path.length - 1] === 'number')
    return (
      <div ref={element} tabIndex={-1} aria-label={label} onBlur={onBlur}>
        {issue && <Alert type="error" message={t(issue.key, issue.params)} />}
        {control}
      </div>
    )
  if (complex)
    return (
      <div
        className="configuration-wide"
        ref={element}
        tabIndex={-1}
        aria-label={label}
        onBlur={onBlur}
      >
        <Collapse
          activeKey={expanded ? ['value'] : []}
          onChange={(keys) => setExpanded(keys.length > 0)}
          items={[
            {
              key: 'value',
              label: (
                <Space>
                  {label}
                  {field.required && <Typography.Text type="danger">*</Typography.Text>}
                </Space>
              ),
              extra: <span onClick={(event) => event.stopPropagation()}>{reset}</span>,
              children: (
                <>
                  <Typography.Paragraph type="secondary">{help}</Typography.Paragraph>
                  {issue && <Alert type="error" message={t(issue.key, issue.params)} />}
                  {control}
                </>
              ),
            },
          ]}
        />
      </div>
    )
  return (
    <div
      className="configuration-field"
      ref={element}
      tabIndex={-1}
      aria-label={label}
      onBlur={onBlur}
    >
      <Form.Item
        label={
          <Space>
            {label}
            {reset}
          </Space>
        }
        required={field.required}
        htmlFor={id}
        tooltip={help}
        validateStatus={issue ? 'error' : ''}
        help={issue ? t(issue.key, issue.params) : undefined}
      >
        {control}
      </Form.Item>
    </div>
  )
}

function ArrayField({
  value,
  field,
  name,
  path,
  onChange,
  disabled,
  format,
  issues,
  validateAll,
  focus,
}: FieldProps) {
  const { t } = useI18n()
  const ids = useRef<string[]>([])
  const sequence = useRef(0)
  const base = useId()
  const values = Array.isArray(value) ? value : []
  while (ids.current.length < values.length) ids.current.push(`${base}-${++sequence.current}`)
  if (ids.current.length > values.length) ids.current.length = values.length
  const item = field.item || { kind: 'string' }
  const change = (next: JsonValue[]) => {
    if (!disabled) onChange(path, next)
  }
  if (item.kind === 'string' && !field.ordered)
    return (
      <Space direction="vertical" className="configuration-wide">
        {item.options ? (
          <CheckboxOptions
            options={item.options}
            value={values.filter((v): v is string => typeof v === 'string')}
            disabled={disabled}
            custom={item.custom}
            label={t(`config.field.${name}`)}
            onChange={change}
          />
        ) : (
          <Select
            mode="tags"
            disabled={disabled}
            aria-label={t(`config.field.${name}`)}
            placeholder={t('config.selectOrEnter')}
            value={values.filter((v): v is string => typeof v === 'string')}
            options={[
              ...new Set([
                ...(item.options || []),
                ...values.filter((v): v is string => typeof v === 'string'),
              ]),
            ].map((v) => ({ value: v, label: identifierLabel(v) }))}
            onChange={change}
          />
        )}
        {value === undefined && (
          <Button type="text" disabled={disabled} onClick={() => change([])}>
            {t('config.setEmpty')}
          </Button>
        )}
      </Space>
    )
  const move = (index: number, offset: number) => {
    const target = index + offset,
      next = [...values]
    ;[next[index], next[target]] = [next[target], next[index]]
    ;[ids.current[index], ids.current[target]] = [ids.current[target], ids.current[index]]
    change(next)
  }
  return (
    <div className="configuration-array">
      {values.map((v, index) => (
        <div className="configuration-row" key={ids.current[index]}>
          <div className="configuration-row-heading">
            <Typography.Text strong>
              {isObject(v) && typeof v.type === 'string'
                ? v.type
                : t('config.item', { number: index + 1 })}
            </Typography.Text>
            <Space>
              <Button
                size="small"
                icon={<ArrowUpOutlined />}
                aria-label={t('config.moveUp')}
                disabled={disabled || index === 0}
                onClick={() => move(index, -1)}
              />
              <Button
                size="small"
                icon={<ArrowDownOutlined />}
                aria-label={t('config.moveDown')}
                disabled={disabled || index === values.length - 1}
                onClick={() => move(index, 1)}
              />
              <Button
                size="small"
                danger
                icon={<DeleteOutlined />}
                aria-label={t('config.removeItem')}
                disabled={disabled}
                onClick={() => {
                  ids.current.splice(index, 1)
                  change(values.filter((_, i) => i !== index))
                }}
              />
            </Space>
          </div>
          <ConfigField
            field={{ ...item, required: true }}
            name={name}
            value={v}
            path={[...path, index]}
            onChange={onChange}
            disabled={disabled}
            format={format}
            issues={issues}
            validateAll={validateAll}
            focus={focus}
          />
        </div>
      ))}
      {!values.length && (
        <Typography.Paragraph type="secondary">
          {t(value === undefined ? 'config.unspecified' : 'config.emptyList')}
        </Typography.Paragraph>
      )}
      <Button
        icon={<PlusOutlined />}
        disabled={disabled}
        onClick={() => change([...values, emptyValue(item)])}
      >
        {t('config.addItem')}
      </Button>
      {value === undefined && (
        <Button type="text" disabled={disabled} onClick={() => change([])}>
          {t('config.setEmpty')}
        </Button>
      )}
    </div>
  )
}

function CheckboxOptions({
  options,
  value,
  disabled,
  custom = false,
  label,
  onChange,
}: {
  options: string[]
  value: string[]
  disabled: boolean
  custom?: boolean
  label: string
  onChange: (value: JsonValue[]) => void
}) {
  const { t } = useI18n()
  const selected = new Set(value)
  const customValues = value.filter((item) => !options.includes(item))
  const knownValues = value.filter((item) => options.includes(item))
  const allSelected = options.length > 0 && options.every((option) => selected.has(option))
  const partiallySelected = !allSelected && options.some((option) => selected.has(option))
  return (
    <div className="configuration-checkboxes" aria-label={label}>
      <div className="configuration-checkboxes-toolbar">
        <Checkbox
          checked={allSelected}
          indeterminate={partiallySelected}
          disabled={disabled || options.length === 0}
          onChange={(event) => onChange(event.target.checked ? [...options, ...customValues] : [])}
        >
          {t('config.selectAll')}
        </Checkbox>
        {partiallySelected || allSelected ? (
          <Button type="link" size="small" disabled={disabled} onClick={() => onChange([])}>
            {t('config.clearAll')}
          </Button>
        ) : null}
      </div>
      <Checkbox.Group
        aria-label={label}
        disabled={disabled}
        value={knownValues}
        options={options.map((option) => ({
          label: identifierLabel(option),
          value: option,
        }))}
        onChange={(next) => onChange([...next.map(String), ...customValues])}
      />
      {custom && (
        <Select
          mode="tags"
          className="configuration-checkboxes-custom"
          aria-label={t('config.customValues')}
          placeholder={t('config.customValues')}
          disabled={disabled}
          value={customValues}
          onChange={(next) =>
            onChange([
              ...knownValues,
              ...next.filter((item): item is string => typeof item === 'string'),
            ])
          }
        />
      )}
    </div>
  )
}

function MapField({
  value,
  onChange,
  disabled,
}: {
  value: JsonValue | undefined
  onChange: (value: JsonObject) => void
  disabled: boolean
}) {
  const { t } = useI18n()
  const [key, setKey] = useState('')
  const entries = isObject(value) ? value : {}
  return (
    <Space direction="vertical" className="configuration-wide">
      {Object.entries(entries).map(([name, content]) => (
        <Space.Compact key={name} block>
          <Input value={name} readOnly aria-label={t('config.metadataKey')} />
          <Input
            value={String(content)}
            disabled={disabled}
            aria-label={t('config.metadataValue')}
            onChange={(event) => onChange({ ...entries, [name]: event.target.value })}
          />
          <Button
            icon={<DeleteOutlined />}
            disabled={disabled}
            aria-label={t('config.removeItem')}
            onClick={() =>
              onChange(Object.fromEntries(Object.entries(entries).filter(([k]) => k !== name)))
            }
          />
        </Space.Compact>
      ))}
      <Space.Compact block>
        <Input
          value={key}
          onChange={(event) => setKey(event.target.value)}
          disabled={disabled}
          placeholder={t('config.metadataKey')}
          aria-label={t('config.metadataKey')}
        />
        <Button
          disabled={
            disabled ||
            !key.trim() ||
            Object.prototype.hasOwnProperty.call(entries, key) ||
            ['__proto__', 'prototype', 'constructor'].includes(key)
          }
          onClick={() => {
            onChange({ ...entries, [key]: '' })
            setKey('')
          }}
        >
          {t('Add')}
        </Button>
      </Space.Compact>
    </Space>
  )
}

function ValidityField({
  value,
  onChange,
  disabled,
  label,
  allowUndefinedExpiry,
}: {
  value: JsonValue | undefined
  onChange: (value: JsonValue | undefined) => void
  disabled: boolean
  label: string
  allowUndefinedExpiry?: boolean
}) {
  const { t } = useI18n()
  const [emptyUnit, setEmptyUnit] = useState('d')
  const text = typeof value === 'string' ? value : ''
  const parsed = duration(text)
  const unit = parsed?.unit || (undefinedExpiry(text) ? 'unlimited' : emptyUnit)
  return (
    <Space.Compact block>
      <InputNumber
        aria-label={label}
        disabled={disabled || unit === 'unlimited'}
        min={1}
        precision={0}
        value={parsed?.amount ?? null}
        onChange={(n) => {
          setEmptyUnit(unit)
          onChange(n == null ? undefined : `${n}${unit}`)
        }}
      />
      <Select
        aria-label={t('config.unit')}
        disabled={disabled}
        value={unit}
        options={['y', 'w', 'd', 'h', 'm', ...(allowUndefinedExpiry ? ['unlimited'] : [])].map(
          (v) => ({
            value: v,
            label: t(`config.unit.${v}`),
          }),
        )}
        onChange={(next) =>
          onChange(next === 'unlimited' ? 'UNDEFINED' : `${parsed?.amount || 1}${next}`)
        }
      />
    </Space.Compact>
  )
}
