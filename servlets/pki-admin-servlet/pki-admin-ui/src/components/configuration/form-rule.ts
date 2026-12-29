// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

import type { Translate } from '../../i18n/catalog.ts'
import { configurationSchema } from './entity-schema.ts'
import { validateConfiguration } from './validation.ts'

export function configurationRule(resource: string, type: string | undefined, t: Translate) {
  return {
    validator: (_rule: unknown, value: unknown) => {
      const schema = configurationSchema(resource, type || '')
      if (!schema) return Promise.resolve()
      const issue = validateConfiguration(typeof value === 'string' ? value : '', schema)[0]
      return issue
        ? Promise.reject(new Error(`${issue.path}: ${t(issue.key, issue.params)}`))
        : Promise.resolve()
    },
  }
}
