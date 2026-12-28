// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

import { Button, Upload, message } from 'antd'
import { UploadOutlined } from '@ant-design/icons'
import { useI18n } from '../../i18n'

const maxBytes = 1024 * 1024

/** Profile name from a file name: certprofile-rootca.json gives rootca. */
export function profileNameFromFile(fileName: string): string {
  return fileName
    .replace(/\.json$/i, '')
    .replace(/^certprofile-/i, '')
    .replace(/[^a-zA-Z0-9_.-]/g, '-')
}

/**
 * Loads the configuration of a certificate profile from a local file into the form. The file is
 * read in the browser only; the text can still be edited before it is saved.
 */
export default function ProfileConfLoader({
  onLoad,
}: {
  onLoad: (conf: string, fileName: string) => void
}) {
  const { t } = useI18n()
  return (
    <Upload
      accept=".json,application/json"
      showUploadList={false}
      beforeUpload={(file) => {
        if (file.size > maxBytes) {
          message.error(t('The profile file must be at most 1 MiB'))
          return Upload.LIST_IGNORE
        }
        file
          .text()
          .then((text) => onLoad(text, file.name))
          .catch(() => message.error(t('Could not read the profile file')))
        return Upload.LIST_IGNORE
      }}
    >
      <Button icon={<UploadOutlined />}>{t('Load from file')}</Button>
    </Upload>
  )
}
