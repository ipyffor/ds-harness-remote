// Password-only subset of upstream components/LoginPanel.tsx; keep its layout/classes.
import { Alert, Button, Card, Form, Input, Segmented, Typography } from 'antd'
import { GithubOutlined } from '@ant-design/icons'
import { useEffect, useState } from 'react'
import { api, type Account } from './api'
import { ThemeToggle } from './ThemeToggle'
import { SiteFooter } from './SiteFooter'

type AuthMode = 'login' | 'register'
interface AuthFormValues { email?: string; account?: string; password: string; inviteCode?: string }

export function LoginPanel({ onAuthSuccess, initialError, initialNotice }: { onAuthSuccess: (account: Account) => void; initialError?: string; initialNotice?: string }) {
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(initialError ?? '')
  const [notice, setNotice] = useState(initialNotice ?? '')
  const [mode, setMode] = useState<AuthMode>('login')
  // Fail closed: keep the signup entry hidden until the server explicitly reports registration enabled.
  const [registrationEnabled, setRegistrationEnabled] = useState(false)
  const [form] = Form.useForm<AuthFormValues>()
  useEffect(() => {
    let active = true
    api<{ enabled: boolean }>('/auth/registration')
      .then(result => { if (active) setRegistrationEnabled(result.enabled === true) })
      .catch(() => { if (active) setRegistrationEnabled(false) })
    return () => { active = false }
  }, [])
  function switchMode(next: AuthMode) {
    if (loading || next === mode) return
    setMode(next); setError(''); setNotice(''); form.resetFields()
  }
  async function submit(values: AuthFormValues) {
    setLoading(true); setError(''); setNotice('')
    try {
      const result = mode === 'login'
        ? await api<Account>('/auth/login', { email: (values.email ?? '').trim(), password: values.password })
        : await api<Account>('/auth/register', { account: (values.account ?? '').trim(), password: values.password, inviteCode: (values.inviteCode ?? '').trim() })
      form.resetFields(mode === 'login' ? ['password'] : ['password', 'inviteCode'])
      onAuthSuccess(result)
    } catch (err) {
      setError(err instanceof Error ? err.message : mode === 'login' ? '登录失败，请重试。' : '注册失败，请重试。')
    } finally { setLoading(false) }
  }
  return <><main className="auth-page">
    <div className="auth-language-menu"><a className="auth-github-link" href="https://github.com/liguobao/dsh-harness-remote" target="_blank" rel="noreferrer"><GithubOutlined /> GitHub</a><ThemeToggle className="auth-theme-toggle" /></div>
    <section className="auth-content">
      <div className="auth-logo-stack"><a className="auth-home-link" href="/" aria-label="返回首页"><img className="auth-brand-icon" src="/brand-whale.webp" alt="" width="48" height="48" /><Typography.Title>DeepSeek Harness Remote</Typography.Title></a></div>
      <Card className="auth-panel">
        <div className="auth-intro">
          <Typography.Title level={3} className="auth-title">{mode === 'login' ? '登录' : '注册'}</Typography.Title>
          {registrationEnabled && <Segmented className="auth-mode-toggle" aria-label="登录或注册" value={mode} disabled={loading} onChange={value => switchMode(value as AuthMode)} options={[{ label: '登录', value: 'login' }, { label: '注册', value: 'register' }]} />}
        </div>
        {notice && <Alert className="selfhost-auth-error" type="success" showIcon message={notice} />}
        {error && <Alert className="selfhost-auth-error" type="error" showIcon message={error} />}
        <Form form={form} layout="vertical" onFinish={submit} requiredMark={false} className="auth-form">
          {mode === 'login'
            ? <>
              <Form.Item name="email" label="账号" rules={[{ required: true, whitespace: true, message: '请输入账号' }, { max: 254, message: '账号不能超过 254 个字符' }]}><Input size="large" placeholder="请输入账号" autoComplete="username" /></Form.Item>
              <Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入密码' }, { max: 1024, message: '密码不能超过 1024 个字符' }]}><Input.Password size="large" placeholder="请输入密码" autoComplete="current-password" /></Form.Item>
            </>
            : <>
              <Form.Item name="account" label="邮箱" rules={[{ required: true, whitespace: true, message: '请输入邮箱' }, { max: 254, message: '邮箱不能超过 254 个字符' }]}><Input size="large" placeholder="请输入邮箱" inputMode="email" autoComplete="email" /></Form.Item>
              <Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入密码' }, { min: 12, message: '密码至少 12 个字符' }, { max: 1024, message: '密码不能超过 1024 个字符' }]}><Input.Password size="large" placeholder="请输入至少 12 个字符的密码" autoComplete="new-password" /></Form.Item>
              <Form.Item name="inviteCode" label="邀请码" rules={[{ required: true, whitespace: true, message: '请输入邀请码' }, { min: 12, message: '邀请码至少 12 个字符' }, { max: 256, message: '邀请码不能超过 256 个字符' }]}><Input.Password size="large" placeholder="请输入邀请码" autoComplete="off" visibilityToggle={false} /></Form.Item>
            </>}
          <Form.Item className="auth-submit-item"><Button loading={loading} block type="primary" size="large" htmlType="submit">{mode === 'login' ? '登录' : '注册'}</Button></Form.Item>
        </Form>
      </Card>
    </section>
  </main><SiteFooter /></>
}
