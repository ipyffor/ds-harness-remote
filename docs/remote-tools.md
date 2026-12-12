# Remote Tools injection

The Host plugin can expose its `remote_*` tools to the local Harness session. These tools let a session discover trusted Remote Hosts and workspaces, then perform explicitly requested operations such as reading sessions, sending messages, waiting, uploading, or downloading files.

Injection is **enabled by default**. Each session starts with only `remote_list_hosts`. Finding at least one online Host, or sending an `@Host` mention selected in the composer, makes the remaining 15 tools available to that session. The full definitions total about 8,000 characters. Activation lasts for the lifetime of the local Agent. A restored Agent can discover Hosts again. Harness versions without scoped registry inclusion or conditional registration expose all 16 tools at startup.

`remote_aggregate_sessions` is a read-only overview that lists recent sessions across every online Host in one call (optionally restricted to `hostIds`). It never drives machines: it only reads session metadata over the same encrypted per-Host tools, isolates per-Host failures, and returns untrusted names/titles for display. Each call reads at most 8 Hosts, 12 workspaces and 100 sessions per Host, and 500 sessions total. Every session row carries its backend, workspace, workspace `path`, session id, title, update time, and the optional running/blank/preset flags, so the same result can open the session directly. Focus a native client on one session before sending messages or approvals.

Turn off **Inject Remote Tools** in the detailed Remote settings when a session should not receive these tools. The setting is stored with the Host profile and takes effect after restarting the Host. Disabling it removes the tools from newly started sessions; it does not revoke existing Remote authorization or change the encrypted transport.

The tools are bounded by the same account, device trust, workspace authority, permission, and operation receipt checks as the native Remote UI. Tool descriptions treat Host and workspace names as untrusted data, and mutation tools require user authorization and an operation ID.

中文说明：Host 插件可以把 `remote_*` 工具注入本地 Harness 会话，用于发现受信任的 Remote Host/工作区，以及在用户明确请求后读取会话、发送消息、等待、上传或下载文件。该开关**默认开启**。会话起初只加载 `remote_list_hosts`。发现至少一台在线主机，或发送在输入框选取的「@主机」后，当前会话才加载其余 15 个工具。全部定义约 8 千字符。恢复会话后可以重新发现主机；不支持按需加载的旧版 Harness 启动时直接提供全部工具。

`remote_aggregate_sessions` 是只读聚合视图：一次调用列出所有在线主机（可用 `hostIds` 限定）的最近会话。它只通过同一套加密的逐主机工具读取会话元数据，不驱动任何机器；单台主机失败互不影响，返回的名称与标题按不可信数据展示。每次最多读取 8 台主机、每台 12 个工作区与 100 个会话、共 500 个会话；每条会话带 backend、工作区、工作区 `path`、sessionId、标题、更新时间和可选的 running/blank/preset，可直接据此打开会话。要发消息或处理审批，请先在原生客户端聚焦到单个会话。

在详细 Remote 设置中关闭「注入 Remote Tools」即可停用，重启 Host 后生效。关闭只影响新启动会话中的工具注入，不会撤销已有授权或改变加密连接。

Codex 工作区也会出现在发现结果中。请从 Remote 侧栏打开这些工作区；Agent 会话工具当前支持 Harness 与 ACP。

### ACP 会话

在调用端和目标 Host 更新插件后，先通过 `remote_list_workspaces` 选取 ACP 工作区，再把返回的 `hostId`（来自响应顶层）、`backend`、`workspaceId` 交给 `remote_create_session` 或 `remote_list_sessions`。用返回的 `sessionId` 调用 `remote_send_message` 发起文字任务。`remote_wait_sessions` 可以同时观察 Harness 和 ACP 会话，看到 `needs_user_input` 时在原生客户端处理审批。后台临时连接关闭后，待审批请求按 Host 配置的断线保留时间处理。通过 `remote_read_session` 分页读取历史，或通过 `remote_interrupt_session` 请求中断。发送回执为 `accepted` 表示 Host 已接收，执行结果以会话历史为准。
