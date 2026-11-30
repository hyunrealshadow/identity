import { describe, expect, it } from 'vitest'

import instanceZhCN from '../../locales/zh-CN'
import auditZhCN from '../locales/zh-CN'
import { auditSettingChanges } from './audit-settings'

const messages: Record<string, string> = { ...instanceZhCN, ...auditZhCN }
const t = ((key: string) => messages[key] ?? key) as never

function text(oldValue: unknown, newValue: unknown) {
  return auditSettingChanges(oldValue, newValue, t).map(
    (change) => `${change.label}: ${change.before} → ${change.after}`,
  )
}

describe('auditSettingChanges', () => {
  it('lists only the settings that changed', () => {
    const hash = { argon2: { variant: 'id', memory_cost: 65536 } }
    expect(
      text(
        { sign_in: { registration_enabled: false, max_failed_attempts: 5 }, password: { min_length: 12, hash_options: hash } },
        { password: { hash_options: { argon2: { variant: 'id', memory_cost: 131072 } }, min_length: 13 }, sign_in: { max_failed_attempts: 5, registration_enabled: true } },
      ),
    ).toEqual([
      '自助注册: 关闭 → 开启',
      '密码最短长度: 12 个字符 → 13 个字符',
      '密码哈希 - 内存: 65536 KiB → 131072 KiB',
    ])
  })

  it('leaves secrets to their own change and names stored codes', () => {
    expect(
      text(
        { sender_name: null, security: 'start_tls', authentication: { method: 'none' } },
        { sender_name: null, security: 'tls', authentication: { method: 'password', username: 'mailer', password: '[redacted]' } },
      ),
    ).toEqual([
      '连接加密: STARTTLS → TLS',
      '身份验证 - 方式: 无 → 用户名和密码',
      '身份验证 - 用户名: 空 → mailer',
    ])
  })

  it('shows a customized template, hiding body digests', () => {
    const changes = auditSettingChanges(
      null,
      { default: { subject: 'Hi', html: 'sha256:00' }, translations: { 'zh-CN': { subject: '你好', html: 'sha256:01' } } },
      t,
    )
    expect(changes.map((change) => [change.label, change.redacted])).toEqual([
      ['主题', false],
      ['HTML 正文', true],
      ['主题 - zh-CN', false],
      ['HTML 正文 - zh-CN', true],
    ])
  })

  it('shows an unlisted setting by its recorded path', () => {
    expect(text({ future: { limit: 1 } }, { future: { limit: 2 } })).toEqual(['future.limit: 1 → 2'])
  })
})
