// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

/**
 * Sets one name=value pair in a XiPKI configuration text (pairs separated by unescaped commas):
 * replaces the pair with this name, or appends it. The other pairs are kept as written.
 */
export function withConfPair(conf: string, name: string, value: string): string {
  const pairs: string[] = []
  let current = ''
  for (let i = 0; i < conf.length; i++) {
    const c = conf[i]
    if (c === '\\' && i + 1 < conf.length) {
      current += c + conf[++i]
    } else if (c === ',') {
      pairs.push(current)
      current = ''
    } else {
      current += c
    }
  }
  pairs.push(current)
  const kept = pairs.filter((pair) => pair.trim() && pair.split('=')[0].trim() !== name)
  return [...kept, `${name}=${value}`].join(',')
}
