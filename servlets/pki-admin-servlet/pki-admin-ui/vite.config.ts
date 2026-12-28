// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Author: palos.chen@trustasia.com

import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ mode }) => {
  const { VITE_API_TARGET } = loadEnv(mode, false)
  const apiTarget = VITE_API_TARGET || 'http://localhost:8080/pki-admin'
  const contextPath = new URL(apiTarget).pathname.replace(/\/+$/, '') || '/'
  const proxy = {
    target: apiTarget,
    changeOrigin: true,
    cookiePathRewrite: { [contextPath]: '/' },
  }

  return {
    base: './',
    plugins: [react()],
    server: {
      port: 5173,
      proxy: {
        '/api': proxy,
        '/health': proxy,
      },
    },
  }
})
