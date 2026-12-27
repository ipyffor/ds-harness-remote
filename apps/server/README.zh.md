# 自部署 Server

[English](README.md) · **中文**

多账号 Remote Server，支持 WebRTC（LAN / P2P / TURN）与端到端加密 Relay。部署方通过环境变量配置引导账号，并可选开启邀请码注册以创建相互隔离的 Web 账号。Web 提供首页、登录与注册入口和设备状态页。Server 不包含在 Host 插件 bundle 中，需要单独部署。

当前版本定位为继续维护的最小自部署 Server。完整 Server Web 的产品形态仍在调整，暂不承诺在本仓库开源当前或未来的完整站点。

## 自部署页面

首页地址是 `/`，点击“开始使用”进入登录页；登录成功后进入 `/app/remote` 设备列表。开启注册后，登录页提供注册入口，填写邮箱、密码与邀请码。Host 和客户端都填写同一个 Server 地址，并登录目标账号。各账号相互隔离：`/api/v1/auth/me`、设备列表与设备操作均以当前登录会话的账号为准，而不使用全局配置。设备凭据由 Server 保存，Web 登录会话使用 HttpOnly Cookie。退出登录只撤销当前 Web 会话，不影响该账号或其他账号的设备令牌。

设备列表只显示当前登录账号的设备，可改动设备名称，也可撤销不再使用的设备（`DELETE /api/v1/account/devices/:id`，需 Web 登录会话）。撤销后该设备立即从列表消失、原有 access/refresh 凭据全部失效，设备记录保留为已撤销状态（同一 `deviceId` 不能再用原密钥或新密钥重新登记）；设备侧收到 `DEVICE_REVOKED` 后会清除本地凭据，重新登录即轮换新身份重新登记。

## 扫码配对与升级

[扫码配对](../../docs/device-pairing-v1.md)默认开启。需要关闭时在 `.env` 中设置 `DSH_SERVER_DEVICE_PAIRING_ENABLED=0` 并重新创建容器。关闭后会清除配对恢复记录，已授权设备仍需单独解绑。

每个实例支持多个相互隔离的 Web 账号，每个账号可配对多台设备。扫码时，Host 和手机至少一端须已登记在同一账号下且未被撤销；仅当两端均未登记时，领取验证码返回 HTTP 403 `PAIRING_REQUIRED`。如果两台都是新设备，请先登录该账号并登记任一端，再扫码。每次确认只授权本次配对的两台设备。单独解绑后须重新扫码确认，普通登录不会恢复关系。

自部署 Server 不再创建独立的 `device_only` 账号。升级后保留这类旧设备的身份记录，但旧凭据不能继续使用，设备也不会自动转入普通账号。

**升级前停服并备份数据卷。** 启动时，若引导账号与密码未变，会将 v1/v2 状态文件自动升级至 v3；设备、membership、refresh token 与可恢复的配对记录保持有效，旧记录会补全明确的归属账号。旧版 Server 无法读取 v3，也不得改写它。回滚需停服并恢复升级前备份，恢复会还原当时的授权和撤销状态。不要手工修改版本号。若持久化的 `configuredAccount` 与 `DSH_SERVER_ACCOUNT` 不一致，Server 启动失败且不修改该文件。

单进程 Server 将短期配对记录加密保存在状态文件中，密钥由部署级材料 `DSH_SERVER_ACCOUNT`、`DSH_SERVER_PASSWORD` 与持久化的 pairing salt 派生，不来自单个账号的密码。保持引导账号和密码不变时，重启后可在原有期限内继续配对或取回同一份凭据。修改引导密码只更新该账号的校验值、撤销该账号的设备令牌，并清除全部待处理的配对恢复记录（因为部署级密钥随之改变）；其他已注册账号及其设备令牌不受影响。该密钥只保护配对状态存储；账号隔离由明确的设备归属与 membership 保证。

## 受控注册

`DSH_SERVER_ACCOUNT` 与 `DSH_SERVER_PASSWORD` 定义部署方控制的引导账号，沿用原有校验。注册默认关闭。设置 `DSH_SERVER_REGISTRATION_CODE` 即可开启；trim 后须为 12–256 字符。这是部署级、可复用的邀请码，不是一次性码；不会持久化、不会在 Web UI 展示，也不会写入日志。

`GET /api/v1/auth/registration` 返回 `{"enabled": boolean}`，供最小 Web 页面判断是否展示注册入口。`POST /api/v1/auth/register` 仅接受严格 JSON `{"account", "password", "inviteCode"}`。账号为 `trim` + `lowercase` 规范化后的邮箱（最多 254 字符）；密码为 12–1024 字符，仅保存按账号随机加盐的 scrypt 校验值。注册成功返回 HTTP 201，响应字段与登录相同：`{"token", "account", "expiresAt", "profile", "isAdmin": false, "canChangePassword": true}`，并设置现有安全 Cookie。

注册未开启、邀请码错误、账号已存在、邮箱或密码无效、JSON 含多余或重复字段时均 fail-closed。注册与登录按 IP 限流。登录对未知账号与错误密码返回相同错误，不暴露账号是否存在。账号总数上限为 1024（含引导账号）。邀请码、密码与 token 不写入日志。

## 修改密码与离线重置

普通注册账号登录后可在设备页点击“修改密码”，或携带当前 Web 会话（Cookie 或 `Authorization: Bearer <accountToken>`）调用：

```http
POST /api/v1/auth/change-password
Content-Type: application/json

{"currentPassword":"当前密码","newPassword":"至少 12 个字符的新密码"}
```

成功返回 `200 {"changed": true}` 并清除当前 Cookie；该账号全部 Web 会话和设备 token 立即失效、活动设备连接断开，需要用新密码重新登录。其他账号及其设备不受影响，待处理配对保留。新密码为 12–1024 字符且不能与当前密码相同。错误响应：未登录或会话失效 `401 ACCOUNT_AUTH_REQUIRED`；引导账号 `403 ACCOUNT_MANAGED_BY_ENV`；当前密码错误 `400 CURRENT_PASSWORD_INVALID`；新旧密码相同 `400 PASSWORD_UNCHANGED`；非 JSON content-type `415 INVALID_MESSAGE`，JSON 解析失败、字段缺失/多余或新密码不合规 `400 INVALID_MESSAGE`；频繁请求 `429 RATE_LIMITED`（每 IP 每分钟 10 次）。

`GET /api/v1/auth/me`、登录和注册响应均返回 `canChangePassword`：引导账号为 `false`，其他注册账号为 `true`。引导账号密码只由 `DSH_SERVER_PASSWORD`（或 env 文件中的该变量）管理，修改后重启生效；在线改密固定返回 `403 ACCOUNT_MANAGED_BY_ENV`。

不提供邮件自助找回密码或 HTTP Admin。普通账号忘记密码时，推荐在 Server 运行时通过本机 Unix Socket 在线重置，无需停服或重启：

```bash
cd /opt/ds-harness-remote && docker compose exec server node dist/cli/reset-password.js <account> --online
# 非交互脚本：密码只从 stdin 首行读取，且必须同时提供 --yes
printf '%s\n' "$NEW_PASSWORD" | docker compose exec -T server node dist/cli/reset-password.js <account> --online --password-stdin --yes
```

在线模式仅提供上述内置 CLI 运维命令，不提供网页端重置入口、Web Admin 或任何公网/HTTP 重置路由。控制通道只监听 Unix domain socket：默认位于 Server 进程的临时目录，由解析后的 `DSH_SERVER_DATA_FILE` 派生（路径含其哈希），Socket 权限为 0600，仅运行 Server 的同一系统用户（容器内为 root/node）可连接；也可用 `DSH_SERVER_CONTROL_SOCKET` 指定绝对路径。该通道不监听 TCP、不经 nginx、不写公网。`--online` 不会获取状态文件锁，也不读取或改写状态文件，只连接本机控制通道；Server 未运行或控制通道不可用时会明确报错并非零退出，此时可停服后改用下面的离线模式。重置成功会立即撤销目标普通账号的全部 Web 会话与设备 token（活动设备连接断开），其他账号不受影响；引导账号 `DSH_SERVER_ACCOUNT` 会被拒绝。每次成功或失败尝试都会写入 `online_reset_password` 认证审计（`source` 为 `local-socket`、`clientAddress` 为 `local`，失败使用固定原因），不记录密码、token 或请求体。

若 Server 未运行、控制通道不可用，或部署方选择离线维护，可停服后由运维在本机离线重置：

```bash
# 先停止 Server（例如 docker compose stop server），确认没有进程占用状态文件
cd apps/server
node --env-file=.env dist/cli/reset-password.js user@example.com
# 非交互脚本必须同时提供 --yes，并从 stdin 首行读取新密码
printf '%s\n' "$NEW_PASSWORD" | node --env-file=.env dist/cli/reset-password.js user@example.com --password-stdin --yes
```

在 Docker Compose 部署中，停服后可执行 `docker compose run --rm --no-deps server node dist/cli/reset-password.js user@example.com`。`dist/cli/reset-password.js` 由构建生成；源码开发也可使用 `pnpm --filter @ds-harness-remote/server reset-password -- <account>`，但脚本不会自动加载 `.env`，需自行导出环境变量。

离线模式下 CLI 从环境读取 `DSH_SERVER_ACCOUNT`、`DSH_SERVER_DATA_FILE`（默认 `data/state.json`）和可选的 `DSH_SERVER_AUTH_AUDIT_FILE`；不会自动读取 `.env`，按上文使用 `--env-file=.env`。`DSH_SERVER_ACCOUNT` 缺失为用法错误；取得锁并读取状态后，其 `trim + lowercase` 归一化值必须与状态 `configuredAccount` 完全一致，不一致时退出 1，且不创建备份、不修改状态、不写审计。CLI 以状态中的 `configuredAccount` 判定并拒绝重置引导账号。在线模式不要求也无法用 `DSH_SERVER_ACCOUNT` 做本地预检，由运行中的 Server 依据自身引导账号拒绝；控制通道路径由 `DSH_SERVER_DATA_FILE` 或 `DSH_SERVER_CONTROL_SOCKET` 决定。

离线模式下 Server 运行时持有 `<DSH_SERVER_DATA_FILE>.lock`，运行中执行会因锁占用失败（在线模式不取得此锁）。锁将持有者 PID、随机 token 和开始时间写入 0600 完整 JSON 临时文件，再通过硬链接原子发布；临时文件随后清理，释放仅在 token 仍匹配时删除锁。仅锁记录有效且持有 PID 已退出时，才可在取得同样原子发布的 `<DSH_SERVER_DATA_FILE>.lock.reclaim` 守卫并复核原锁后回收死锁；守卫防止并发回收者删除彼此新发布的锁。空内容、格式错误或不可读锁 fail-closed 且不自动删除；持有者已退出或不可读的回收守卫同样 fail-closed。PID 存活判断只在同一 PID namespace 内可靠；Docker 容器与 CLI 可能处于不同 namespace，可能把陈旧锁误判为存活，或把运行中进程误判为已退出，因此不得仅凭 PID 自动回收跨容器遗留锁。离线重置前必须确认 Server 已停止；确认无进程使用状态文件后，才可人工检查并删除遗留的 `<DSH_SERVER_DATA_FILE>.lock` 或 `<DSH_SERVER_DATA_FILE>.lock.reclaim`，切勿在 Server 可能仍在运行时删除。

离线模式取得锁并校验环境账号后，CLI 创建仅属主可读写的 `<DSH_SERVER_DATA_FILE>.bak.<timestamp>` 备份（不覆盖既有备份），只重置目标普通账号的 verifier 并删除其设备 token，保留其他账号、设备、membership 和 pairings，然后用 0600 临时文件 + rename 原子写回；备份或写盘失败不替换原状态，写入失败会清理临时状态文件，已创建的备份保留。锁在 `finally` 中释放。离线模式退出码：0 成功，1 运维失败（锁或守卫不可用/被占用、环境账号与状态不一致、引导账号、状态文件不可读/无效、账号不存在、备份或写盘失败），2 用法或输入错误。成功写回状态后才记录 `cli_reset_password` 审计；审计写入失败仅告警，不回滚已提交重置且仍退出 0。在线模式退出码：0 成功，1 控制通道不可用或 Server 拒绝/写入失败，2 用法或输入错误；服务端在重置成功或失败后记录 `online_reset_password` 审计，CLI 不另写状态审计。

### 认证审计

认证审计默认追加到 `<DSH_SERVER_DATA_FILE>` 同目录的 `auth-audit.jsonl`，可用 `DSH_SERVER_AUTH_AUDIT_FILE` 指定其他路径（trim 后为空时使用默认值）。审计目录不存在时以 0700 创建（已有目录权限不变）；审计文件在每次追加前后设为 0600，轮转归档（含既有归档）也设为 0600。追加将超过 10 MiB 时先轮转，最多保留 3 个归档 `auth-audit.jsonl.1`–`.3`。随仓库提供的 Compose 文件已透传 `DSH_SERVER_AUTH_AUDIT_FILE`；Docker 内该路径按容器解析，应使用数据卷内路径（例如 `/data/auth-audit.jsonl`）。记录字段为 `ts`、`event`、`outcome`、`account`、`reason`、`clientAddress`、`source`；事件包括 `register`、`login`、`logout`、`change_password`、`refresh_failed`、`cli_reset_password`、`online_reset_password`。在线重置使用 `source: local-socket`、`clientAddress: local`，成功原因为 `ok`，失败使用固定原因（如 `invalid_account`、`invalid_password`、`unknown_account`、`account_managed_by_env`）。不记录密码、token、Cookie、邀请码或请求体。审计写入失败只记录脱敏告警，不阻断注册、登录、登出、刷新或改密；离线重置在状态写回后审计失败仅告警，密码仍已重置。

## 刷新响应丢失恢复

刷新成功但响应丢失时，重试旧 refresh token 会返回同一组后继凭据，Server 重启后也可恢复。恢复持续到后继再次轮换、撤销或过期，不延长任何 token 的生命周期。若恢复的 access token 已过期，可用恢复的 refresh token 再次轮换。更早的旧 token 会被拒绝，但不撤销当前有效凭据。

已有设备数据保持兼容。升级前已经消耗的 token 没有恢复元数据，无法恢复；已撤销或过期的凭据仍需重新登录。仅更新 Plugin 不会增加此 Server 行为。恢复元数据不保存明文 bearer token，详见 [刷新协议](../../docs/protocol.md#82-refresh)。

## 无头 Host 重新授权

Headless Host 的 refresh token 过期后，可用已有身份重新取得设备凭据而不登记新设备：

```http
POST /api/v1/devices/reauthorize
Authorization: Bearer <webAccountToken>
```

请求 body 与 `/api/v1/devices/register` 相同；Server 仅在该 `deviceId` 已存在、未撤销且 `role` /
`identityKey` 完全匹配时签发新 token pair，并保留原身份，使已配对客户端继续信任原公钥。
记录缺失返回 `404 DEVICE_NOT_FOUND`，已撤销返回 `403 DEVICE_REVOKED`，身份不匹配返回
`409 PEER_IDENTITY_MISMATCH`，均不会创建新设备。旧版 Server 返回 `404 METHOD_NOT_FOUND`，
插件会 fail-closed 报告不支持而不会回退普通注册。

本机可直接运行：

```bash
DSH_REMOTE_SERVER=https://remote.example.com \
  ds-harness-remote reauthorize --email owner@example.com
```

命令只为已有 Host 身份更新凭据，保留设备名称和版本信息。已启用自动重连、正在等待凭据的 Host 会在成功后恢复上线，其他情况请启动或重启 Harness 实例。详见
[Host 插件接入指南](../../docs/plugin-integration.md#55-已有设备的重新授权不新建登记)。

## Docker 部署

使用官方最新版镜像（`latest`）：

```text
ghcr.io/liguobao/ds-harness-remote/server:latest
```

```bash
cd apps/server
cp .env.example .env
# 编辑 .env，设置引导账号、密码和访问地址（可选设置注册邀请码）
docker compose pull server
docker compose up -d --no-build server
```

打开 <http://localhost:8080>。设备凭据保存在 `server-data` 卷；停止使用 `docker compose down`。

更新到最新发布的镜像，在同一目录执行（保留 `.env` 和现有数据卷）：

```bash
docker compose pull server
docker compose up -d --no-build server
```

`latest` 指向最近一次 Tag 工作流发布的镜像，不跟随 main 分支。若要从当前源码自行构建，执行 `docker compose up -d --build server`。

若镜像启动时无法解析 `@ds-harness-remote/protocol`（旧镜像为 `@dsh-remote/protocol`），更新源码后执行 `docker compose build --no-cache server && docker compose up -d server`。镜像显式包含 protocol 编译产物，并在构建阶段校验 Server 的模块加载；重建会保留数据卷。

GitHub Tag 工作流发布包含 `linux/amd64` 和 `linux/arm64` 的多架构生产镜像，拉取时 Docker 自动选择匹配的架构。生产环境应使用 HTTPS 反向代理，不要直接把 Node 监听端口暴露到公网。

### 页面白屏或静态资源返回 403

`DSH_SERVER_PUBLIC_URL` 必须与浏览器实际访问的 origin 一致，包括 `http` / `https`、域名和非默认端口；不要填写容器内部地址或页面路径。例如通过 `https://remote.example.com` 访问时，在 `.env` 设置：

```dotenv
DSH_SERVER_PUBLIC_URL=https://remote.example.com
```

修改后执行 `docker compose up -d --force-recreate server`；仅 `docker compose restart` 不会更新环境变量。使用预构建镜像时可加 `--no-build`。保留现有数据卷，不要执行 `down -v`。

如果 JS/CSS 返回 403，且响应 JSON 中为 `AUTH_INVALID`，优先核对上述配置与请求的 `Origin`。Server 在静态资源处理前执行 origin 校验；因此首页可能打开，JS/CSS 却被拒绝，浏览器随后报告 MIME 为 `application/json` 并白屏。不要通过修改 MIME 或删除 origin 校验来绕过。若响应来自反向代理，则检查代理访问规则；代理应保留浏览器原始 `Origin`。

源码 Docker 构建报 protocol 入口无法解析时，也检查文件权限（`ls -ld packages/protocol packages/protocol/package.json`）。镜像会规范化发布文件的读取/目录遍历权限，并在最终 `node` 用户下校验模块加载。

## 本地启动

需要 Node.js 22、pnpm 9.15.4。在仓库根目录执行：

```bash
pnpm install
pnpm --filter @ds-harness-remote/protocol build
pnpm --filter @ds-harness-remote/server build
cp apps/server/.env.example apps/server/.env
```

编辑 `apps/server/.env`，设置引导账号和至少 12 字符的密码，可选设置 `DSH_SERVER_REGISTRATION_CODE`，然后启动：

```bash
cd apps/server
node --env-file=.env dist/main.js
```

打开 <http://localhost:8080>。Host 和客户端填写同一 Server 地址，使用同一账号密码登录。建议账号使用邮箱格式，以兼容现有客户端。未设置 `DSH_SERVER_REGISTRATION_CODE` 时注册关闭。

| 环境变量 | 用途 / 默认值 |
| --- | --- |
| `DSH_SERVER_ACCOUNT` | 必填，引导 Web 登录账号 |
| `DSH_SERVER_PASSWORD` | 必填，引导账号密码，至少 12 字符 |
| `DSH_SERVER_REGISTRATION_CODE` | 可选，用于注册更多账号的部署级邀请码。留空（默认）关闭注册；trim 后须为 12–256 字符。可重复使用，不是一次性码，且不会持久化。 |
| `DSH_SERVER_PUBLIC_URL` | 浏览器访问地址，默认 `http://localhost:8080` |
| `DSH_SERVER_HOST` | 监听/端口映射地址，默认 `127.0.0.1`；局域网设为 `0.0.0.0` |
| `DSH_SERVER_PORT` | 默认 `8080` |
| `DSH_SERVER_DATA_FILE` | 默认 `data/state.json`，相对启动目录。运行中的 Server 持有 `<DSH_SERVER_DATA_FILE>.lock`，离线重置前须停服；在线重置走独立控制 socket，无需停服。已退出持有者的锁只能在 `.lock.reclaim` 守卫下回收；空/不可读锁与陈旧守卫 fail-closed。跨 Docker 容器 PID namespace 的遗留锁不能仅凭 PID 自动回收，详见上文。 |
| `DSH_SERVER_CONTROL_SOCKET` | 可选，本机在线重置所用 Unix domain socket 路径，须为绝对路径；默认在 Server 进程临时目录下由解析后的 `DSH_SERVER_DATA_FILE` 的哈希派生，权限 0600，仅同系统用户可连接。仅改变控制通道位置，不改变状态文件路径。 |
| `DSH_SERVER_AUTH_AUDIT_FILE` | 可选，认证审计 JSONL 路径；默认使用与 `DSH_SERVER_DATA_FILE` 同目录的 `auth-audit.jsonl`。新建目录 0700、文件 0600（既有文件与归档会收紧为 0600），追加将超过 10 MiB 时先轮转并最多保留 3 个归档；Compose 已透传该变量；不记录密码、token、Cookie、邀请码或请求体。 |
| `DSH_SERVER_TRUSTED_PROXY_IPS` | 受信任反向代理 peer IP 列表，逗号分隔；留空（默认）时忽略转发 IP |
| `DSH_SERVER_P2P_ENABLED` | 独立信令服务，默认 `0`。仅设为 `1` 时开放 `/ws/v1/p2p` |
| `DSH_SERVER_WEBRTC_ENABLED` | 主连接 `/ws/v1/connect` 的 WebRTC，默认 `1`。设为 `0` 时关闭服务端 WebRTC 协调并声明仅 Relay（完整禁止带内 `remote.transport.upgrade.v1` 升级还需配套新版 Host 插件或客户端），不改变独立 `/ws/v1/p2p` 接口 |
| `DSH_SERVER_STUN_URLS` | 下发给 Host/Client 的 STUN URL，逗号分隔；留空（默认）时只使用 host candidate |
| `DSH_SERVER_WEBRTC_FALLBACK_TIMEOUT_MS` | 在 `hello.ack` 下发的 WebRTC 回退超时提示，单位毫秒（整数 1–2147483647）。留空时，仅支持直连 WebRTC 的握手下发 3000，其余下发 12000。实际等待时间由客户端按自身规则决定。 |
| `DSH_SERVER_TURN_URLS` | TURN URL，逗号分隔；必须同时配置 `DSH_SERVER_TURN_SECRET` 或 `DSH_SERVER_TURN_USERNAME` + `DSH_SERVER_TURN_PASSWORD` |
| `DSH_SERVER_TURN_SECRET` | coturn REST API 共享密钥；不会下发给客户端 |
| `DSH_SERVER_TURN_USERNAME` | 无法使用共享密钥的部署的静态 TURN 用户名；与 `DSH_SERVER_TURN_SECRET` 互斥 |
| `DSH_SERVER_TURN_PASSWORD` | 静态 TURN 密码；必须与 `DSH_SERVER_TURN_USERNAME` 同时配置 |
| `DSH_SERVER_TURN_TTL_SECONDS` | TURN credential 有效期秒数，60–3600，默认 `300`（仅对短期凭据生效） |
| `DSH_SERVER_MAX_UPLOAD_BYTES` | 可选的 TURN/Relay 文件传输上限（字节，1–1073741824）。留空保持插件默认额度（20 MiB，会员 100 MiB）；LAN/P2P 仍由插件限制为 1 GiB。 |
| `DSH_SERVER_ATTENTION_WEBHOOK_URL` | 可选，零明文盲唤醒 Webhook 地址；留空（默认）关闭。仅允许 `https:` 或本机回环 `http://127.0.0.1` / `http://localhost` / `http://[::1]`，禁止内嵌用户名/密码且不跟随 HTTP 重定向 |
| `DSH_SERVER_DEVICE_PAIRING_ENABLED` | 设备扫码配对（`dsh-pairing-v1` / `fragment-ticket-v1`），默认 `1`。设为 `0` 时关闭 `/api/v1/device-pairing/*` 并不在 `/api/v1/auth/oauth/providers` 中声明配对能力 |

公网使用 HTTPS 反向代理，并将 `DSH_SERVER_PUBLIC_URL` 设为实际域名；代理需支持 `/ws/v1/connect` 的 WebSocket Upgrade，空闲超时大于 75 秒。

## 可选的独立 P2P 信令

默认关闭。只在需要为两个外部客户端提供打洞服务时，在 `.env` 中设置 `DSH_SERVER_P2P_ENABLED=1`，并让反向代理转发 `/ws/v1/p2p` 的 WebSocket Upgrade。此开关不影响原有 `/ws/v1/connect` 和 DSH 的 WebRTC、TURN、Relay。独立接口只使用 `DSH_SERVER_STUN_URLS`，留空时仅使用本机候选。浏览器的 Origin 必须匹配 `DSH_SERVER_PUBLIC_URL`。

此接口无需 DSH 登录。双方在 5 秒内发送 `{"type":"join","roomId":"…","deviceId":"…"}`。房间标识是双方约定的 32 字节随机值的无填充 base64url 编码，也可由共享密钥在本地派生。可选的 `deviceId` 为安装时随机生成的 UUID，省略时每次分配新标识。第一端收到 `waiting`，匹配后双方收到 `matched`、角色、会话 ID 和 STUN 配置。双方交换 `offer`、`answer` 和 `ice`，各发 `ready` 后关闭信令。房间最多保留 60 秒。房间匹配不验证身份，客户端应在传输业务数据前自行完成双向认证，切勿发送共享密钥。

沿用现有数据卷。每次加入向 `<DSH_SERVER_DATA_FILE>.p2p-devices.jsonl` 追加一条设备摘要和时间记录，每次信令结束向 `<DSH_SERVER_DATA_FILE>.p2p-connections.jsonl` 追加一条连接摘要。两份文件按会话 ID 关联，长期保留，不写入原始设备 ID、房间标识、IP、SDP 或 ICE。请按磁盘容量安排轮转。异常停机可能缺少结束记录。

## WebRTC 与 TURN

Server 协调与托管 Server 相同的四条路径：`LAN -> P2P -> TURN -> Relay`。

- 在已授权连接的两台设备之间转发 WebRTC `signal.offer` / `signal.answer` / `signal.ice`，并转发发起方的 `transport.selected`（包含对旧 Host 的 `lan -> p2p` 兼容降级）。
- 仅向正在建立的连接的两台设备签发短期 STUN/TURN 配置：`GET /api/v1/turn/credentials`。TURN credential 采用 coturn REST API：`username=<过期秒级时间戳>:<deviceId>`，`credential=base64(HMAC-SHA1(secret, username))`。
- `DSH_SERVER_MAX_UPLOAD_BYTES` 可覆盖 TURN/Relay 文件传输上限。Server 在 `connect.incoming` 中下发给 Host，Host 将生效值以能力声明给 Client，两端共同校验。留空保持原有 20 MiB / 会员 100 MiB 分档；LAN/P2P 不经过 Server，仍由插件限制为 1 GiB。
- Server 不读取也不解密业务流量：WebRTC 直接承载 Noise 密文，TURN 只转发 WebRTC 数据包，Relay 通过 WebSocket 转发密文。
- WebRTC/TURN 不可用时客户端会自动回退到加密 Relay。STUN 和 TURN 留空时，局域网设备仍可通过 host candidate 直连。在 `/ws/v1/connect` 关闭服务端 WebRTC 协调并下发 `webrtcEnabled: false`，请设置 `DSH_SERVER_WEBRTC_ENABLED=0`。由于 Server 盲转发 Noise 密文，完整禁止带内 WebRTC 升级（`remote.transport.upgrade.v1`）还需 Host 插件或客户端任一端升级到支持该门禁的版本（否则自动模式的移动端对旧版 Host 仍可能发起带内直连升级）。

需要单独部署 coturn，配置 `use-auth-secret` 且 `static-auth-secret` 与 `DSH_SERVER_TURN_SECRET` 一致，开放 TURN 端口（通常为 3478/UDP、TCP 以及 relay 端口段），并让 STUN/TURN URL 指向 Host 与 Client 都能访问的地址。HTTPS 反向代理只需承载控制 WebSocket 与 REST API，WebRTC/TURN 流量不经过它。

无法使用共享密钥的 TURN 部署可改设 `DSH_SERVER_TURN_USERNAME` + `DSH_SERVER_TURN_PASSWORD`（与 `DSH_SERVER_TURN_SECRET` 互斥，二者不可同时配置）；Server 会把静态凭据下发给连接参与方。优先使用 REST API 短期凭据——静态凭据在轮换前被所有连接共用。

### 反向代理下的限流

默认按 socket peer IP 限流并忽略 `X-Forwarded-For`。使用反向代理时所有连接都来自代理，全部客户端会共用 240/min 的 API 限额和 20/min 的登录限额。将 `DSH_SERVER_TRUSTED_PROXY_IPS` 设为受信任代理 peer IP 的逗号分隔列表，即可按真实客户端 IP 分别限流：

```dotenv
DSH_SERVER_TRUSTED_PROXY_IPS=172.18.0.2,2001:db8::2
```

只接受纯 IPv4 / IPv6 字面量；端口（`10.0.0.1:8080`）、CIDR 网段（`10.0.0.0/8`）和域名会在启动时报错，也不会默认信任任何私网网段。IPv4-mapped IPv6（`::ffff:127.0.0.1`）会规范化为 `127.0.0.1`，两种写法匹配同一条配置。

来自受信任 peer 的请求必须带且仅带一个 `X-Forwarded-For` 头，且值为单个 IP 字面量。缺失、重复、逗号分隔多 IP、`IP:port` 或域名都会返回 HTTP 400 `INVALID_MESSAGE`。其他 peer 的请求一律按 socket IP 处理，客户端无法自行伪造该头来冒充别的地址。

受信任代理必须**覆盖** `X-Forwarded-For` 为真实客户端 IP（不要追加或透传客户端自带的值），并且 Server 端口不能直接暴露到公网，否则信任边界会被绕过。在 Docker 中应填写代理**在 Server 容器内看到的地址**（可用 `docker network inspect <网络名>` 查看），不是 `127.0.0.1`：容器内该地址是 Server 自身。WebSocket 连接和共享同一公网 NAT IP 的客户端仍按同一 IP 共享限额。

修改后执行 `docker compose up -d --force-recreate server`；`docker compose restart` 不会重新加载环境变量。

## 功能

- 支持多个相互隔离的 Web 账号及可选邀请码注册，并提供设备注册、凭据刷新、设备发现、Control、WebRTC LAN/P2P/TURN 协调与端到端加密 Relay。
- 单进程运行；持久化保存 v3 状态。重启后设备凭据保留，Web 需重新登录；修改引导账号密码只会要求该账号的设备重新授权，并清除待处理配对。普通注册账号可在 Web 自助改密；遗忘密码可在 Server 运行时通过本机 Unix Socket 在线重置（`reset-password --online`），也可停服后通过本地 CLI 离线重置；认证审计默认写入数据文件旁的 `auth-audit.jsonl`。

验证：`pnpm --filter @ds-harness-remote/server test`。真实跨机与长期连接仍待回归。UI 复用来源见 [web/UPSTREAM.md](web/UPSTREAM.md)。

## 常见问题

### 会开源当前的完整 Server Web 吗？

暂不考虑。Server Web 的产品形态我还在调整，后续会按实际思路继续演进；当前仓库只承诺维护上面介绍的最小自部署版本。

### 为什么没有 Admin、账号管理和 Remote Web？

自部署 Server 支持多个相互隔离的 Web 账号，以便按账号隔离设备与配对。账号管理（列出、重命名、删除或邮件找回账号）、邀请码签发 API、Admin UI 与 Remote Web 会话 UI 不在范围内。普通账号可登录后自助改密，遗忘密码可由运维通过本机 Unix Socket 在线重置（`reset-password --online`），也可停服后用本地 CLI 离线重置；这不新增任何公网/HTTP 重置路由或网页管理入口。引导账号密码由 `DSH_SERVER_PASSWORD` 管理。Remote Web 稳定后，未来也可能加入当前 Server；目前没有固定时间表。

## 发布 Tag 检查

发布 Tag 必须与根 `package.json` 和 `packages/plugin/package.json` 的版本一致，例如 `v0.4.15`。Tag 工作流会执行 workspace check、测试、构建、插件 npm 打包、Browser 扩展打包和 SHA256 校验；Server Docker 镜像也从同一个 Tag 构建。

本地可先运行：

```bash
pnpm --filter './packages/**' -r build
pnpm -r check
pnpm -r test
NODE_ENV=production pnpm --workspace-concurrency=1 -r build
node scripts/verify-dsh-plugin.mjs
pnpm --dir packages/plugin pack --pack-destination /tmp/dsh-release-assets
```
