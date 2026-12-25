import { Alert, Form, Input, Modal, Typography } from 'antd'
import { useEffect, useState } from 'react'
import { api } from './api'

interface ChangePasswordValues {
  currentPassword: string
  newPassword: string
  confirmPassword: string
}

export function ChangePasswordModal({ open, onCancel, onPasswordChanged }: {
  open: boolean
  onCancel: () => void
  onPasswordChanged: () => void
}) {
  const [form] = Form.useForm<ChangePasswordValues>()
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!open) return
    form.resetFields()
    setError('')
  }, [open, form])

  async function submit(values: ChangePasswordValues) {
    setSubmitting(true); setError('')
    try {
      await api<unknown>('/auth/change-password', { currentPassword: values.currentPassword, newPassword: values.newPassword })
      form.resetFields()
      onPasswordChanged()
    } catch (err) {
      setError(err instanceof Error ? err.message : '修改密码失败，请重试。')
    } finally { setSubmitting(false) }
  }

  return <Modal
    open={open}
    title="修改密码"
    okText="确认修改"
    cancelText="取消"
    confirmLoading={submitting}
    onOk={() => form.submit()}
    onCancel={() => { if (!submitting) onCancel() }}
  >
    <Typography.Paragraph type="secondary">修改成功后所有已登录会话将失效，需要使用新密码重新登录。</Typography.Paragraph>
    {error && <Alert className="selfhost-auth-error" type="error" showIcon message={error} />}
    <Form form={form} layout="vertical" onFinish={submit} requiredMark={false} className="auth-form">
      <Form.Item name="currentPassword" label="当前密码" rules={[{ required: true, message: '请输入当前密码' }, { max: 1024, message: '密码不能超过 1024 个字符' }]}>
        <Input.Password autoComplete="current-password" placeholder="请输入当前密码" />
      </Form.Item>
      <Form.Item name="newPassword" label="新密码" rules={[{ required: true, message: '请输入新密码' }, { min: 12, message: '新密码至少 12 个字符' }, { max: 1024, message: '密码不能超过 1024 个字符' }]}>
        <Input.Password autoComplete="new-password" placeholder="请输入至少 12 个字符的新密码" />
      </Form.Item>
      <Form.Item
        name="confirmPassword"
        label="确认新密码"
        dependencies={['newPassword']}
        rules={[
          { required: true, message: '请再次输入新密码' },
          ({ getFieldValue }) => ({
            validator(_rule: unknown, value: string | undefined) {
              if (value === undefined || value === '' || getFieldValue('newPassword') === value) return Promise.resolve()
              return Promise.reject(new Error('两次输入的密码不一致'))
            },
          }),
        ]}
      >
        <Input.Password autoComplete="new-password" placeholder="请再次输入新密码" />
      </Form.Item>
    </Form>
  </Modal>
}
