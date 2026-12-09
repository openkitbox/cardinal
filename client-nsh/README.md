# Cardinal NSH 客户端

这是 Cardinal 唯一的管理客户端，使用 NSH 和 TSX 实现，通过 HTTP/SSE 访问网关，并读取 `~/.ox/config.toml`。普通用户仍使用独立的 Web 门户。

界面采用下划线页签、页面操作栏、概览指标及趋势、账号卡片/列表、路由关系视图、紧凑管理表格、内联编辑和设置子页。共享 SSE 活动状态由应用外壳管理，页面使用同一份 bootstrap 数据。支持主题选择、全局提示和快捷键。具体设计与视觉验收约定见 [DESIGN.md](DESIGN.md)。

## 运行

本地 `Taskfile.yml` 提供客户端快捷任务：

```bash
task client:run            # macOS 原生窗口，热重载
task client:run-prod       # macOS 原生窗口，release
task client:run-web        # 浏览器，默认 8899；task client:run-web -- 9000 可改端口
task client:check
task client:build
task client:test
task client:prod           # 打包并打开 macOS .app（首次要编译 runner）
```

也可以直接调 CLI：

```bash
nsh run client-nsh --target macos
nsh run client-nsh --target web --port 8899
nsh check client-nsh
nsh build client-nsh
nsh test client-nsh
```

`nsh.json` 声明的能力：

- `network.hosts: ["*"]` — 网关地址是可配置的，可能是本机也可能是远端域名。
- `homeDir` + `fs.read/write: ["${homeDir}/.ox"]` — 读取 `[gateway]`、持久化 `[gui]` 的显示设置。
- `windows` + `application` — 桌面主窗口与应用菜单/退出。
- `clipboard` — 管理员主动复制表格中的密钥等字段。
- `openUrl: { schemes: ["https"] }` — 打开 WorkBuddy/Cursor 等浏览器登录页；只允许 HTTPS 链接。

管理员令牌只放在内存里，不写回配置文件，也不在界面上显示明文。`[gui]` 的写回保留其他行和注释。

## 已实现的页面

| 页签 | 数据来源 | 交互 |
|---|---|---|
| 概览 | 共享 bootstrap、`/api/usage/window`、`/api/usage/trend` | KPI、按 route/model/provider/client/user 切分的趋势、共享 SSE 活动流 |
| 账号 | bootstrap + providers/keys/quotas/key-groups + 登录端点 | 供应商与账号增删改、启停/归档、白名单、代理、分组、排序、额度探测、Kiro/Antigravity 导入、OpenCode/Cursor/OpenAI/WorkBuddy/ZCode 设备登录 |
| 路由 | bootstrap + `/api/routes/{alias}` | 路由增删改、策略/权重/并发/时段规则/档位/effort 编辑器 |
| 请求 | `/api/requests`、`/api/requests/{id}/bodies`、`/api/traces/{id}` | 状态/时间窗/key/user 过滤、客户端搜索、body 与路由追踪 |
| 用户 | `/api/users`、`/api/user-groups`、`/api/users/{id}/entries` | 用户与用户组增删改、充值/调整、流水、对账、筛选搜索 |
| 密钥 | `/api/gateway-keys` | 创建/编辑/启停、额度 USD、过期日期、路由白名单、复制明文 |
| 设置 | 本地 TOML + `/api/portal/*` | 网关连接（本次会话）、时区与销售模式写回、邮件/OAuth provider 编辑、支付公开字段只读卡 |

## 代码结构

```text
App.tsx              外壳：页签、状态栏、共享 bootstrap 和活动订阅
src/config.ts        ~/.ox/config.toml 的读取与 [gui] 写回
src/api.ts           网关 REST 客户端 + SSE 订阅
src/format.ts        数字/金额/时间的显示格式
src/activity.ts      SSE 事件 reducer + 退避重连
src/portal.ts        邮件/OAuth 表单校验与掩码语义
src/portal_form.tsx  设置页两个可编辑卡片
src/payment_status.ts 支付公开字段解析
src/forms.tsx        通用字段/选项/表单面板
src/design.tsx       视觉原语：图标底座、状态点、Meter、抽屉、可搜索选择、空状态
src/ui.tsx           Card / Stat / Table / StateView 等原语
src/page_actions.tsx 页面操作栏注册与卸载清理
src/pages.tsx        概览与设置
src/usage_chart.tsx  趋势图及分类统计展示
src/pages/*.tsx      账号 / 路由 / 请求 / 用户 / 密钥 五个管理页
theme.json           GitHub-light 风格的设计 token
DESIGN.md            布局与交互约定
App.test.tsx         无头验收测试（网络用 stub）
tests/               纯逻辑单测（portal / activity / payment_status）
```

## 要不要把 Rust 逻辑抽成 nshm？

不需要。业务在 gateway 进程里，配置读写、掩码校验和 SSE 状态由客户端的 TypeScript 模块负责，并由现有测试验证。

需要原生能力的场景才值得写 nshm，例如 Keychain、系统托盘、原生组件、已有重型 Rust crate 的计算。当前 NSH 自带的 `fetch`（含流式 body）、`fs/promises`、`os.homedir`、Intl 时区已经覆盖 Cardinal 客户端所需，所以这个 app 是**零 Rust 扩展**的 TSX 应用。

## 开发约定

后续界面改动以当前 NSH 客户端为基准，使用隔离的 mock 数据进行 headless 测试和截图检查，不需要真实网关。

NSH 的响应式只跟踪 JSX 里的读取：组件函数体里的 `switch (signal())` / `if (signal())` 只会执行一次。条件渲染一律用 `<If>` / `<Each>`，`Resource` 与信号以 accessor 形式传给子组件，避免 bootstrap 刷新时把子页面的加载冲掉。
