export interface Account { account: string; canChangePassword?: boolean }
export interface Device {
  deviceId: string; name: string; role: 'host' | 'client'; platform: string;
  clientVersion: string; harnessVersion?: string; online: boolean; lastSeenAt?: number;
}
export interface DeviceList { items: Device[]; serverUrl: string; transport: string }
export class RequestError extends Error {
  constructor(message: string, readonly status: number) { super(message) }
}
export async function api<T>(path: string, body?: unknown, method?: 'GET' | 'POST' | 'DELETE'): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, {
      method: method ?? (body === undefined ? 'GET' : 'POST'),
      credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(10000),
    })
  } catch { throw new RequestError('连接失败，请重试。', 0) }
  const data = await response.json()
  if (!response.ok) {
    const messages: Record<string, string> = { AUTH_INVALID: '账号或密码错误，请重试。', ACCOUNT_AUTH_REQUIRED: '登录已过期，请重新登录。', RATE_LIMITED: '请求频繁，请稍后重试。', DEVICE_NOT_FOUND: '设备不存在，请刷新后重试。', DEVICE_REVOKED: '该设备已被撤销，请重新登录。', REGISTRATION_DISABLED: '注册已关闭。', REGISTRATION_CLOSED: '注册已关闭。', INVITE_INVALID: '邀请码无效，请重试。', INVITE_CODE_INVALID: '邀请码无效，请重试。', REGISTRATION_CODE_INVALID: '邀请码无效，请重试。', ACCOUNT_EXISTS: '该账号已注册，请直接登录。', ACCOUNT_ALREADY_EXISTS: '该账号已注册，请直接登录。', ACCOUNT_LIMIT_REACHED: '注册账号数量已达上限。', INVALID_MESSAGE: '输入无效，请检查后重试。', CURRENT_PASSWORD_INVALID: '当前密码不正确。', PASSWORD_UNCHANGED: '新密码不能与当前密码相同。', ACCOUNT_MANAGED_BY_ENV: '引导账号密码由服务端环境变量管理，无法在此修改。' }
    throw new RequestError(messages[data.error?.code] ?? '请求失败，请稍后重试。', response.status)
  }
  return data as T
}
