// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com
// Copyright (c) 2026 trustasia-com. All rights reserved.

// Matches XiPKI Validity.getInstance, including bare integer days and weeks.
export function duration(value: string): { amount: number; unit: string } | undefined {
  const match = /^\+?(\d+)([ywdhm])?$/i.exec(value)
  if (!match) return undefined
  const amount = Number(match[1])
  return amount > 0 && amount <= 2147483647
    ? { amount, unit: match[2]?.toLowerCase() || 'd' }
    : undefined
}
export const undefinedExpiry = (value: string) =>
  ['UNDEFINED', '99991231235959Z'].includes(value.toUpperCase())
