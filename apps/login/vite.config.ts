import type { TLSSocket } from 'node:tls'

import { defineConfig, esmExternalRequirePlugin, type Plugin } from 'vite'
import { devtools } from '@tanstack/devtools-vite'
import basicSsl from '@vitejs/plugin-basic-ssl'

import { tanstackStart } from '@tanstack/react-start/plugin/vite'
import { nitro } from 'nitro/vite'

import viteReact from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

/**
 * Nitro's development worker receives each request from an internal
 * `http://127.0.0.1:<port>` hop, so the Host the browser used is lost and
 * every same-origin form POST would be refused. Record it the way a reverse
 * proxy would, replacing whatever the client sent.
 */
function forwardOriginalHost(): Plugin {
  return {
    name: 'identity:forward-original-host',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((request, _response, next) => {
        const host = request.headers[':authority'] ?? request.headers.host
        if (typeof host === 'string' && host) {
          const forwarded = {
            'x-forwarded-host': host,
            'x-forwarded-proto': (request.socket as TLSSocket).encrypted ? 'https' : 'http',
          }
          // Nitro builds its request from `rawHeaders`, a getter on HTTP/2
          // requests, so the entries are replaced on the instance.
          const raw: string[] = []
          for (let index = 0; index < request.rawHeaders.length; index += 2) {
            if (!(request.rawHeaders[index].toLowerCase() in forwarded)) {
              raw.push(request.rawHeaders[index], request.rawHeaders[index + 1])
            }
          }
          for (const [name, value] of Object.entries(forwarded)) {
            request.headers[name] = value
            raw.push(name, value)
          }
          Object.defineProperty(request, 'rawHeaders', { value: raw, configurable: true })
        }
        next()
      })
    },
  }
}

const config = defineConfig(({ command, isPreview, mode }) => {
  const isTest = mode === 'test'
  const isDevelopment = command === 'serve' && !isPreview && !isTest

  if (isDevelopment) {
    // The local Identity server uses an auto-generated self-signed certificate.
    // Scope this relaxation to the Vite development process only.
    process.env.NODE_TLS_REJECT_UNAUTHORIZED ??= '0'
  }

  return {
    resolve: { tsconfigPaths: true },
    server: {
      allowedHosts: ['login', 'login.localhost'],
    },
    environments: {
      ssr: {
        build: {
          rolldownOptions: {
            // React stays external here and Nitro bundles it afterward, which
            // it cannot do for a `require` left by a CommonJS dependency: that
            // would load a second React at runtime and break server rendering.
            plugins: [
              esmExternalRequirePlugin({ external: [/^react(\/.*)?$/, /^react-dom(\/.*)?$/] }),
            ],
          },
        },
      },
    },
    plugins: [
      isDevelopment && forwardOriginalHost(),
      isDevelopment && basicSsl(),
      devtools(),
      tailwindcss(),
      tanstackStart(),
      !isTest && nitro(),
      viteReact(),
    ],
  }
})

export default config
