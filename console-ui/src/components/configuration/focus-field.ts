// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

/** Focus controls only inside the requested field, never across the document. */
export function focusConfigurationField(element: HTMLDivElement | null): void {
  if (!element) return
  const control =
    element.querySelector<HTMLElement>('input:not(:disabled), textarea:not(:disabled)') ||
    element.querySelector<HTMLElement>('button:not(:disabled)')
  ;(control || element).focus({ preventScroll: true })
  element.scrollIntoView({ block: 'center', behavior: 'smooth' })
}
