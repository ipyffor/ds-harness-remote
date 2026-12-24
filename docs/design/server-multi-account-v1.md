# 自部署 Server 多账号注册与登录：决策、验收与测试标准

日期：2026-12-23  
状态：实施契约

## 1. 目标与边界

在 `apps/server` 支持多个彼此隔离的 Web 账号，提供受控注册、登录、登出和最小 Web 注册入口，同时保持现有设备注册、扫码配对、刷新恢复和加密转发行为。

本需求不包含 Admin、邀请码签发接口、账号列表管理、账号改名/删除/找回密码、Remote Web 会话 UI，也不改变现有设备协议或 Noise/盲转发边界。

## 2. 实施决策

### D1. 账号身份

- 登录标识为 email。写入前执行 `trim + lowercase`，最大 254 字符；规范化后的值是唯一、不可变的账号键。
- 不开放改名，避免历史 `ownerAccount` 和 membership 失联。所有 Web session 必须绑定该账号键，不能再只保存 token 过期时间。
- 口令为 12–1024 字符。每个账号使用独立随机 salt 与 scrypt verifier；不得保存或记录明文口令。

### D2. 引导账号与受控注册

- `DSH_SERVER_ACCOUNT` / `DSH_SERVER_PASSWORD` 继续提供部署者控制的引导账号，启动校验和现有单账号部署保持兼容。
- 新增 `DSH_SERVER_REGISTRATION_CODE`。空白或未配置表示注册关闭；非空值 trim 后须为 12–256 字符。该码是部署级、可复用的注册邀请码，不设计为一次性，不持久化，不提供签发接口。
- 注册接口无需预先登录，但必须提供正确邀请码。错误邀请码、关闭注册和重复账号必须有明确且不泄露敏感信息的错误响应；注册与登录均按 IP 限流。
- 默认不得把既有实例变成公开注册实例。邀请码、口令和 token 不得写日志。

### D3. API 与 Web

- `GET /api/v1/auth/registration` 返回 `{ enabled: boolean }`，仅用于最小 Web 页面判断是否展示注册入口。
- `POST /api/v1/auth/register` 使用 strict JSON `{ account, password, inviteCode }`。成功返回 201，并返回与现有登录完全兼容的 `{ token, account, expiresAt, profile, isAdmin:false }`，同时设置现有安全 Cookie。
- 登录成功返回请求账号的身份；`/auth/me`、设备列表和设备操作均使用 session 中的账号，不再读取全局配置账号。
- 登出只撤销当前 Web session，不撤销该账号或其他账号的设备 token，保持现有行为。
- Web 仅增加注册/登录切换及 email、口令、邀请码表单，不增加账号管理或远程会话功能。

### D4. 单文件状态 v3 与迁移

- 将现有单文件状态升级为 v3：保存 `accounts`、`configuredAccount`、独立 `pairingSalt` 与 `pairingAccount`，并保留 devices、memberships、tokens、pairings 等原有状态。`pairingAccount` 只保存建库/迁移时原始 trim 账号供密钥派生，不作为授权依据。
- 迁移和后续写入必须沿用同文件原子持久化。注册在异步创建账号前必须预留 Web session 容量，登录与注册统一计算 active + pending session；任何失败释放预留，容量满时不得创建账号，账号落盘后的 session 提交不得再因容量失败。失败不得留下半账号或有效会话。
- v1/v2 在引导账号和口令未变时迁移为 v3，旧设备、membership、refresh token 和可恢复配对数据必须继续有效。
- 迁移时为旧记录补齐显式 owner；账号及 owner 字段按同一 `trim + lowercase` 规则规范化，标准账号记录的冲突、缺失或未知 owner 必须 fail-closed。不得在多账号运行时把缺失 owner 默认归给当前请求账号。仅为兼容旧数据，可保留 owner 一致且两端均显式 legacy `device_only` 的 membership；其不能经标准账号路径访问。显式 legacy `device_only`、撤销和配对限制不得被“迁移”为普通账号设备。
- v3 中 `DSH_SERVER_ACCOUNT` 与持久化的 `configuredAccount` 不一致时启动失败且不修改文件，禁止静默覆盖、删除或接管旧身份。
- 引导口令变化只更新该引导账号 verifier、撤销其设备 token；因部署级配对密钥变化，所有待恢复 pairings 必须清除。其他注册账号及其设备 token 不得被误撤销。
- 旧版本程序读到 v3 必须 fail-closed，不得忽略新字段后重写状态。

### D5. 设备、配对与刷新隔离

- 账号 Bearer token 决定新设备的 `ownerAccount`；不得给设备注册、token pair 或 refresh 请求增加 `account` 字段。
- 所有设备列表、改名、删除、presence、membership、connect/relay 和配对恢复均按显式 owner 鉴权。账号 A 不得读取、修改、删除、刷新或配对账号 B 的资源。
- 重新注册已有设备时保留 `ownerAccount`、`accountKind`、`pairingRestricted`、`inboundOnly`，不得借缺省值改变身份或权限。
- 配对所有权来自已认证设备，不再来自 `this.account`。保留 `pairingRestricted`、`inboundOnly`、legacy `device_only` 和撤销即失效语义。
- 继续保证 refresh 原子轮换、祖先拒绝、丢响应恢复和失败不消费 token；不同账号的恢复状态互不影响。

### D6. 部署级配对存储密钥

- 配对密文使用部署级密钥，而非每个注册账号的口令派生密钥。密钥继续由持久化 `pairingAccount`、`DSH_SERVER_PASSWORD` 与持久化 `pairingSalt` 按现有 `dsh-pairing-storage/v1` 规则派生。v1/v2 迁移时 `pairingAccount` 取当时的原始 trim 引导账号，以继续解开旧密文；v3 重启后仅改变环境账号大小写不得改变密钥。
- 该密钥只保护服务器配对状态存储，不作为账号归属或授权依据；账号隔离仍由显式 owner 和 membership 强制执行。
- 不用 verifier、Web token 或设备 token 替代配对密钥，不引入新的明文主密钥文件。

### D7. 限额与失败关闭

- 保持现有 Web session、设备 token 和 API 限额；注册与登录共享或分别使用有界的每 IP 限流桶。
- 账号总量上限为 1024（含引导账号），达到上限拒绝新注册，状态不得增长。
- 不存在账号与错误口令返回相同登录错误；不得通过响应内容枚举账号。
- 状态损坏、持久化失败、未知标准账号 owner、跨账号 token/cookie 身份不一致均 fail-closed；legacy `device_only` token 不因迁移获得可用账号身份。

## 3. 行为验收标准

| 编号 | 必须通过的验收行为 |
| --- | --- |
| AC-01 | 未配置邀请码时注册关闭；配置后，正确邀请码和合规 email/口令可注册并立即访问 `/auth/me`。重启后仍可登录。 |
| AC-02 | 错误邀请码、弱口令、非法 email、超长字段、额外字段、非法/重复 JSON 字段均被拒绝，且不创建账号或 session。 |
| AC-03 | 大小写和首尾空白别名视为同一账号；重复及并发重复注册最多一个成功，不覆盖原口令或设备。 |
| AC-04 | 两个账号分别登录得到各自身份；`/auth/me`、profile 和登录响应正确，原消费端严格解析仍通过。登出仅使当前 session 失效。 |
| AC-05 | 登录/注册限流、Origin 与 `sec-fetch-site` 校验、安全 Cookie、session 过期和全局容量限制继续生效。 |
| AC-06 | 账号 A/B 分别注册 Host、Client 后，设备列表、改名、删除、presence、membership 与 connect/relay 严格隔离；IDOR 不泄露跨账号资源。 |
| AC-07 | 设备归属只来自账号凭据；设备重新注册不改变 owner/kind/限制字段，不能跨账号抢占 device id 或 identity。 |
| AC-08 | 各账号 refresh 轮换、并发刷新、丢响应恢复、重启恢复、祖先拒绝和持久化失败回滚均通过，且互不影响。 |
| AC-09 | 第二个账号可完成扫码配对并在重启后恢复；Host/Client owner 与 membership 均属该账号，legacy `device_only`、inbound-only 和 pairingRestricted 不回归。 |
| AC-10 | 旧 v1/v2 数据在原引导账号/口令下迁移后，设备、membership、refresh token 和配对恢复保持可用；显式 owner 被补齐。 |
| AC-11 | v3 引导账号不一致时拒绝启动且文件不变；引导改密只撤销该账号 token，其他账号不受影响，所有 pairings 按密钥变化清理。 |
| AC-12 | 状态损坏、写盘失败、未知标准账号 owner 和跨账号凭据混用均失败关闭，不返回有效身份、不消耗 refresh token、不写明文秘密；legacy `device_only` 兼容记录不能经标准账号路径访问。 |
| AC-13 | 设备注册/token pair 请求和响应契约不增加 `account` 字段，protocol fixtures 与共享包无需因本需求变更。 |
| AC-14 | Web 可完成注册和登录；注册关闭时不展示可用注册入口。不存在 Admin、账号列表或 Remote Web 会话 UI。 |
| AC-15 | 账号达到 1024 后拒绝注册；所有内存和持久化集合仍有界，失败请求不绕过限额。 |

## 4. 测试标准与完成门禁

1. 先添加行为测试，再修改实现。新增 `apps/server/tests/multi-account.test.ts` 覆盖 AC-01–AC-08、AC-12、AC-15；迁移和配对场景可扩充 `refresh-recovery.test.ts`、`pairing-recovery.test.ts`、`pairing-and-dsh-go.test.ts` 与 `server.test.ts`。
2. 复用现有 `start/request/device`、临时目录、端口 0 和 Store 测试 harness。多输入变体使用 `scripts/test-scenarios.mjs`，禁止纯展示 UI、文案或源码字符串匹配测试。
3. 必须验证反向边界：跨账号 IDOR、重复注册、错误邀请码、伪造/混用凭据、未知 owner、持久化失败和旧版本读取 v3。
4. 最小充分自测命令：

   ```sh
   pnpm --filter @ds-harness-remote/server check
   pnpm --filter @ds-harness-remote/server test
   pnpm exec oxlint --type-aware --quiet apps/server
   node scripts/check-repository-contracts.mjs
   pnpm --filter @ds-harness-remote/server build
   ```

5. 若实际触碰共享包或 protocol fixtures，必须追加对应构建、fixtures/消费端测试及生成产物同步；本设计的目标是不需要这些变更。
6. 完成前由独立子代理检查最终 `git diff`、`git status` 和关键账号/owner 符号，并附完整测试命令、通过数量和输出尾部原文。不得删除、跳过或放宽既有测试来通过门禁。
7. 不将临时地址、日志、构建哈希、测试输出或调试截图写入本文档；交付时另行报告实际执行结果及未执行范围。
