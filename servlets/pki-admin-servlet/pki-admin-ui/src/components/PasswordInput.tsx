// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

import type { ClipboardEvent, DragEvent } from 'react'
import { Input } from 'antd'
import type { PasswordProps } from 'antd/es/input'

const block = (event: ClipboardEvent | DragEvent) => event.preventDefault()

/**
 * Password field: the value can be pasted in but not copied, cut or dragged out, also while it
 * is shown in clear text by the visibility toggle.
 */
export default function PasswordInput(props: PasswordProps) {
  return <Input.Password {...props} onCopy={block} onCut={block} onDragStart={block} />
}
