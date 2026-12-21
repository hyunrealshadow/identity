import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { deleteCookie, getCookie, setCookie } from '@tanstack/react-start/server'

const IV_LENGTH = 12
const TAG_LENGTH = 16
/** Browsers drop a cookie whose name and value exceed this, without an error. */
const MAX_COOKIE_BYTES = 4096

/**
 * The value cannot be kept by a browser. Failing here keeps the caller from
 * redirecting to a page that would find no session and start over.
 */
export class SessionCookieTooLargeError extends Error {
  constructor(name: string, size: number) {
    super(`Session cookie ${name} needs ${size} bytes, over the ${MAX_COOKIE_BYTES} byte limit`)
    this.name = 'SessionCookieTooLargeError'
  }
}

export interface SessionCookieConfig {
  name: string
  /** Hex-encoded 32-byte key derived from the deployment session secret. */
  password: string
  maxAge: number
  /**
   * Cookies one value may span: `name`, then `name.1`, `name.2`... For a
   * payload that is already sealed elsewhere and so cannot shrink further.
   */
  maxChunks?: number
}

export interface SessionCookie<T> {
  data: T
  update(value: Partial<T>): void
  clear(): void
}

function key(password: string): Buffer {
  const value = Buffer.from(password, 'hex')
  if (value.length !== 32) throw new Error('session password must be 32 bytes')
  return value
}

function seal(value: unknown, password: string): string {
  const iv = randomBytes(IV_LENGTH)
  const cipher = createCipheriv('aes-256-gcm', key(password), iv)
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(value), 'utf8')),
    cipher.final(),
  ])
  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url')
}

function unseal<T>(token: string, password: string): T | null {
  try {
    const raw = Buffer.from(token, 'base64url')
    if (raw.length <= IV_LENGTH + TAG_LENGTH) return null
    const iv = raw.subarray(0, IV_LENGTH)
    const tag = raw.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH)
    const decipher = createDecipheriv('aes-256-gcm', key(password), iv)
    decipher.setAuthTag(tag)
    const plaintext = Buffer.concat([
      decipher.update(raw.subarray(IV_LENGTH + TAG_LENGTH)),
      decipher.final(),
    ])
    return JSON.parse(plaintext.toString('utf8')) as T
  } catch {
    // An unreadable or tampered cookie is treated as absent: the request
    // continues unauthenticated instead of failing or trusting its content.
    return null
  }
}

function cookieOptions(maxAge: number) {
  return {
    httpOnly: true,
    secure: true,
    sameSite: 'lax' as const,
    path: '/',
    maxAge,
  }
}

/**
 * Encrypted, authenticated session cookie built on the request/response
 * helpers of TanStack Start. The payload is never readable or forgeable by the
 * browser, and separate cookie names use independently derived keys.
 */
export function createSessionCookie<T extends object>({
  name,
  password,
  maxAge,
  maxChunks = 1,
}: SessionCookieConfig): SessionCookie<T> {
  const chunkName = (index: number) => (index === 0 ? name : `${name}.${index}`)
  // A chunk sized for the longest chunk name keeps every cookie within limit.
  const chunkSize = MAX_COOKIE_BYTES - chunkName(maxChunks - 1).length
  const stored = readChunks()
  const decoded = stored ? unseal<T>(stored, password) : null
  const data = (decoded ?? {}) as T

  function readChunks() {
    const first = getCookie(name)
    if (!first) return undefined
    let value = first
    for (let index = 1; index < maxChunks; index += 1) {
      const next = getCookie(chunkName(index))
      if (!next) break
      value += next
    }
    // A missing or stale chunk fails authentication and reads as absent.
    return value
  }

  return {
    data,
    update(value) {
      const sealed = seal({ ...data, ...value }, password)
      const chunks = Math.ceil(sealed.length / chunkSize)
      if (chunks > maxChunks) {
        throw new SessionCookieTooLargeError(name, name.length + sealed.length)
      }
      // Keep the in-request view in sync with what a later read would decode.
      Object.assign(data, value)
      for (let index = 0; index < maxChunks; index += 1) {
        if (index < chunks) {
          setCookie(
            chunkName(index),
            sealed.slice(index * chunkSize, (index + 1) * chunkSize),
            cookieOptions(maxAge),
          )
        } else if (index > 0) {
          deleteCookie(chunkName(index), cookieOptions(maxAge))
        }
      }
    },
    clear() {
      for (let index = 0; index < maxChunks; index += 1) {
        deleteCookie(chunkName(index), cookieOptions(maxAge))
      }
    },
  }
}
