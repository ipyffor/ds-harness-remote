# 自部署 Server 多账号注册、登录与密码管理：决策、验收与测试标准

日期：2026-12-23  
状态：实施契约

## 1. 目标与边界

在 `apps/server` 支持多个彼此隔离的 Web 账号，提供受控注册、登录、登出、普通账号自助改密、本地离线密码重置和最小 Web 注册/改密入口，同时保持现有设备注册、扫码配对、刷新恢复和加密转发行为。

本需求不包含 Admin、邀请码签发接口、账号列表管理、账号改名/删除、邮件自助找回密码和 Remote Web 会话 UI；普通账号登录后可自助改密，忘记密码由运维停服后使用本地 CLI 重置。也不改变现有设备协议或 Noise/盲转发边界。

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
- `GET /api/v1/auth/me` 在身份字段之外返回 `canChangePassword`：引导账号为 `false`，其他注册账号为 `true`；登录和注册响应保持原有字段，不包含该字段。
- `POST /api/v1/auth/change-password` 接受严格 JSON `{ currentPassword, newPassword }`，要求当前 Web session。普通账号成功返回 200 `{ changed: true }`，撤销该账号全部 Web session 与设备 token、断开其活动设备连接并清除当前 Cookie，旧口令随即失效；新密码 12–1024 字符，当前口令错误返回 400 `CURRENT_PASSWORD_INVALID`，新旧相同返回 400 `PASSWORD_UNCHANGED`，引导账号返回 403 `ACCOUNT_MANAGED_BY_ENV`，按 IP 限流。其他账号及其设备不受影响，待处理 pairings 不清除。改密以状态持久化为提交点；提交后的会话、Cookie 清理与活动设备断连按 best-effort 逐项执行，单项失败不回滚已提交的 verifier、token 撤销或成功响应（见 D8）。
- 引导账号密码只由 `DSH_SERVER_PASSWORD`（或 env 文件中的该变量）管理，在线不提供修改。
- 登出只撤销当前 Web session，不撤销该账号或其他账号的设备 token，保持现有行为。
- Web 增加注册/登录切换、email/口令/邀请码表单和设备页改密入口；不增加账号管理或远程会话功能。

### D4. 单文件状态 v3 与迁移

- 将现有单文件状态升级为 v3：保存 `accounts`、`configuredAccount`、独立 `pairingSalt` 与 `pairingAccount`，并保留 devices、memberships、tokens、pairings 等原有状态。`pairingAccount` 只保存建库/迁移时原始 trim 账号供密钥派生，不作为授权依据。
- 迁移和后续写入必须沿用同文件原子持久化。注册在异步创建账号前必须预留 Web session 容量，登录与注册统一计算 active + pending session；任何失败释放预留，容量满时不得创建账号，账号落盘后的 session 提交不得再因容量失败。失败不得留下半账号或有效会话。
- v1/v2 在引导账号和口令未变时迁移为 v3，旧设备、membership、refresh token 和可恢复配对数据必须继续有效。
- 迁移时为旧记录补齐显式 owner；账号及 owner 字段按同一 `trim + lowercase` 规则规范化，标准账号记录的冲突、缺失或未知 owner 必须 fail-closed。不得在多账号运行时把缺失 owner 默认归给当前请求账号。仅为兼容旧数据，可保留 owner 一致且两端均显式 legacy `device_only` 的 membership；其不能经标准账号路径访问。显式 legacy `device_only`、撤销和配对限制不得被“迁移”为普通账号设备。
- v3 中 `DSH_SERVER_ACCOUNT` 与持久化的 `configuredAccount` 不一致时启动失败且不修改文件，禁止静默覆盖、删除或接管旧身份。
- 密码管理不新增 state 字段，state 保持 v3：在线改密和离线重置都只重写目标账号的 `accounts` salt/verifier，并删除该账号的设备 `tokens`；其他账号、设备、membership 和 pairings 保留。
- 引导口令变化只更新该引导账号 verifier、撤销其设备 token；因部署级配对密钥变化，所有待恢复 pairings 必须清除。其他注册账号及其设备 token 不得被误撤销。在线对引导账号改密返回 403 `ACCOUNT_MANAGED_BY_ENV`；只有修改 `DSH_SERVER_PASSWORD` 并重启才会触发上述行为。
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
- 普通账号在线改密或离线重置不改变部署级配对密钥，因此不清除 pairings；只有引导账号口令变化会清除。

### D7. 限额与失败关闭

- 保持现有 Web session、设备 token 和 API 限额；注册与登录共享或分别使用有界的每 IP 限流桶。在线改密按每 IP 每分钟 10 次限流。
- 账号总量上限为 1024（含引导账号），达到上限拒绝新注册，状态不得增长。
- 不存在账号与错误口令返回相同登录错误；不得通过响应内容枚举账号。
- 状态损坏、持久化失败、未知标准账号 owner、跨账号 token/cookie 身份不一致均 fail-closed；legacy `device_only` token 不因迁移获得可用账号身份。

### D8. 密码管理与认证审计

- 不提供邮件自助找回密码或 HTTP Admin。普通账号遗忘密码时，运维必须停止 Server 后在本机运行 `pnpm --filter @ds-harness-remote/server reset-password -- <account>`。交互式终端隐藏输入新密码；非交互脚本必须同时提供 `--password-stdin --yes`，从 stdin 首行读取密码。CLI 直接读取进程环境，不自动加载 `.env`；运维须提供 `DSH_SERVER_ACCOUNT`（缺失为用法错误，退出 2）、`DSH_SERVER_DATA_FILE`（默认 `data/state.json`）和可选的 `DSH_SERVER_AUTH_AUDIT_FILE`。CLI 取得锁并读取 v3 状态后，要求 `DSH_SERVER_ACCOUNT` 与状态 `configuredAccount` 均按 `trim + lowercase` 归一化后完全一致；不一致时退出 1，不创建备份、不写回状态、不写审计。CLI 以状态中的 `configuredAccount` 判定并拒绝重置引导账号，目标账号按规范化账号精确匹配唯一普通账号。
- CLI 先取得状态文件旁的 `<DSH_SERVER_DATA_FILE>.lock`；Server 运行时持有同名锁，因此锁被占用即失败。锁记录 `pid`、随机 `token` 和 `startedAt`，以 0600 完整 JSON 写入同目录临时文件后通过硬链接原子发布，读取者不会看到半写内容，临时文件随后清理；释放仅在锁内 token 仍匹配时删除锁，绝不删除其他持有者的锁。只有锁记录有效且持有 PID 已退出时，才可在取得同名 `<lock>.reclaim` 守卫（同样以临时文件加硬链接原子发布，记录 PID/token）并重新复核原锁后回收死锁；守卫防止并发回收者删除彼此新发布的锁。空内容、格式错误或不可读的锁，以及持有者已退出或不可读的回收守卫，均 fail-closed，不自动删除。PID 存活判断只在同一 PID namespace 内可靠；Docker 容器与 CLI 可能使用不同 namespace，可能把已退出锁误判为存活，或把仍在运行的持有者误判为已退出，因此不得仅凭 PID 自动回收跨容器遗留锁。运维必须在重置前确认 Server 已停止；只有确认无进程使用状态文件后，才可人工检查并删除遗留的 `<DSH_SERVER_DATA_FILE>.lock` 或 `<DSH_SERVER_DATA_FILE>.lock.reclaim`。随后读取 v3 状态并校验环境账号，创建仅属主可读写（0600）的 `${DSH_SERVER_DATA_FILE}.bak.<timestamp>` 备份（不覆盖既有备份）；仅重置目标账号并删除该账号设备 token，保留其他账号、设备、membership、pairings 和其余 state；用 0600 临时文件加 rename 原子写回。备份或写盘失败不替换原状态，写入失败会清理临时文件；已创建的备份保留。锁在操作结束时于 finally 中释放。状态写回成功后才追加 `cli_reset_password` 审计；审计失败仅告警，不回滚已提交重置且 CLI 仍退出 0。退出码：0 成功，1 运维失败（锁或守卫不可用/被占用、环境账号与状态不一致、引导账号、状态不可读或无效、账号不存在、备份或写盘失败），2 用法或输入错误。
- 认证审计默认写入数据文件同目录的 `auth-audit.jsonl`，可由 `DSH_SERVER_AUTH_AUDIT_FILE` 覆盖；该变量 trim 后为空时使用默认值。审计目录不存在时以 0700 创建（已有目录权限不变）；审计文件在每次追加前后都设为 0600，轮转时归档文件（含既有归档）也统一设为 0600。JSONL；追加会使单个文件超过 10 MiB 时先轮转，最多保留 3 个归档，命名 `auth-audit.jsonl.1`–`.3`。
- 审计记录字段为 `ts`、`event`、`outcome`、`account`、`reason`、`clientAddress`、`source`。事件为 `register`、`login`、`logout`、`change_password`、`refresh_failed`、`cli_reset_password`；`outcome` 为 `success`/`failure`，HTTP 请求 `source=http`，CLI 为 `source=cli` 且 `clientAddress=local`。不得记录密码、token、Cookie、邀请码或请求体。
- 认证审计写入失败只记录脱敏告警，不得阻断注册、登录、登出、刷新或改密；离线重置在状态已写回后审计失败也仅告警，密码仍已重置。普通账号在线改密以状态持久化为提交点；提交后的 Web session 删除、当前 Cookie 清除和活动设备断连均按 best-effort 逐项执行，单项失败不跳过其余项、不回滚已提交的 verifier/token 撤销，也不改变已成功提交的 200 响应；提交后仍尝试写入成功审计，审计失败同样只告警。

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
| AC-14 | Web 可完成注册、登录和普通账号改密；引导账号不提供可用改密入口；注册关闭时不展示可用注册入口。不存在 Admin、账号列表或 Remote Web 会话 UI。 |
| AC-15 | 账号达到 1024 后拒绝注册；所有内存和持久化集合仍有界，失败请求不绕过限额。 |
| AC-16 | 普通账号改密需当前口令与会话；成功后该账号全部 Web session 与设备 token 失效、活动设备连接断开、当前 Cookie 清除，旧口令不可登录、新口令可登录，其他账号不受影响且 pairings 保留；提交后的清理按 best-effort 逐项容错，不影响已提交结果或 200 响应；引导账号在线改密返回 403 `ACCOUNT_MANAGED_BY_ENV`；`/auth/me` 的 `canChangePassword` 正确，登录/注册响应不额外带该字段。 |
| AC-17 | 停服后本地 CLI 可重置指定普通账号密码，拒绝引导账号；运行中的锁阻止重置；仅重置目标账号并保留其他账号、设备、membership 和 pairings，写入前创建 0600 备份并以临时文件 + rename 原子替换；成功写入 CLI 审计，审计失败不改变重置结果；退出码和审计字段符合 D8，状态仍为 v3 且不含密码、token、邀请码或请求体。 |
| AC-18 | 数据文件锁以 0600 完整临时文件 + 硬链接原子发布，记录 PID/随机 token；释放仅在 token 匹配时删除自身锁；仅有效且持有 PID 已退出的锁可在取得 `<lock>.reclaim` 守卫并复核后回收；空/不可读锁、持有者已退出或不可读的回收守卫均 fail-closed，跨 Docker PID namespace 不依赖 PID 自动回收。CLI 的 `DSH_SERVER_ACCOUNT` 与 `state.configuredAccount` 归一化后不一致时拒绝重置，且不创建备份、不改状态、不写审计。 |

## 4. 测试标准与完成门禁

1. 先添加行为测试，再修改实现。新增 `apps/server/tests/multi-account.test.ts` 覆盖 AC-01–AC-08、AC-12、AC-15；迁移和配对场景可扩充 `refresh-recovery.test.ts`、`pairing-recovery.test.ts`、`pairing-and-dsh-go.test.ts` 与 `server.test.ts`。在线改密、离线重置、数据文件锁与认证审计由 `auth-password.test.ts`、`reset-password-cli.test.ts`、`data-file-lock.test.ts`、`auth-audit.test.ts` 覆盖。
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
