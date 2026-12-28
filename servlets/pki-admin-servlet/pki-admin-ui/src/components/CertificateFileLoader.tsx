// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

import { Button, Upload, message } from 'antd'
import { UploadOutlined } from '@ant-design/icons'
import { useI18n } from '../i18n'

const maxBytes = 1024 * 1024

/**
 * Text of a certificate file for a form field: a PEM file as it is, a binary file (X.509 DER or
 * C509 CBOR) as Base64. The server parses and checks it.
 */
export function certificateText(bytes: Uint8Array): string {
  const text = new TextDecoder().decode(bytes)
  if (text.trimStart().startsWith('-----BEGIN')) return text.trim()
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary)
}

/** Loads an X.509 or C509 certificate file, PEM or binary, into a form field. */
export default function CertificateFileLoader({ onLoad }: { onLoad: (text: string) => void }) {
  const { t } = useI18n()
  return (
    <Upload
      accept=".pem,.crt,.cer,.der,.c509,.cbor"
      showUploadList={false}
      beforeUpload={(file) => {
        if (file.size > maxBytes) {
          message.error(t('The certificate file must be at most 1 MiB'))
          return Upload.LIST_IGNORE
        }
        file
          .arrayBuffer()
          .then((buffer) => onLoad(certificateText(new Uint8Array(buffer))))
          .catch(() => message.error(t('Could not read the certificate file')))
        return Upload.LIST_IGNORE
      }}
    >
      <Button icon={<UploadOutlined />}>{t('Load certificate file')}</Button>
    </Upload>
  )
}
