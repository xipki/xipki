// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

import { Button, Upload, message } from 'antd'
import { UploadOutlined } from '@ant-design/icons'
import { useI18n } from '../i18n'

const maxBytes = 2 * 1024 * 1024

/** Loads a PKCS#12 keystore file and passes it as Base64. */
export default function KeystoreFileLoader({
  accept,
  onLoad,
}: {
  accept: string
  onLoad: (base64: string) => void
}) {
  const { t } = useI18n()
  return (
    <Upload
      accept={accept}
      showUploadList={false}
      beforeUpload={(file) => {
        if (file.size > maxBytes) {
          message.error(t('The keystore file must be at most 2 MiB'))
          return Upload.LIST_IGNORE
        }
        file
          .arrayBuffer()
          .then((buffer) => {
            const bytes = new Uint8Array(buffer)
            let binary = ''
            for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
            onLoad(btoa(binary))
          })
          .catch(() => message.error(t('Could not read the keystore file')))
        return Upload.LIST_IGNORE
      }}
    >
      <Button icon={<UploadOutlined />}>{t('Load keystore file')}</Button>
    </Upload>
  )
}
