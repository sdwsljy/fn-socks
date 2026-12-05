# SOCKS 代理（fn-socks）

面向飞牛私有云（fnOS）的一站式 SOCKS5 / HTTP 代理管理应用：把节点订阅、节点测速、多端口出口和 sing-box 核心集中在一个本地界面里管理。设计思路参考 [PassWall2](https://github.com/Openwrt-Passwall/openwrt-passwall2)，核心能力：

- **节点订阅**：添加 / 更新 / 删除订阅，自动识别并解析常见订阅格式
- **SOCKS5 / HTTP 代理**：基于 sing-box 的 mixed 入站，同一端口同时提供 SOCKS5 与 HTTP 代理，可指定节点出口

完全离线可用：后端为 Python 标准库实现（零 pip 依赖），前端为原生 HTML/CSS/JS，不加载任何 CDN 资源。

---

## 功能特性

| 模块 | 说明 |
| --- | --- |
| 节点订阅 | 支持 base64 链接（ss / ssr / vmess / vless / trojan / hysteria / hysteria2 / tuic / socks5）、Clash YAML、sing-box JSON、SSD 格式；可设置自定义 User-Agent、定时自动更新；展示套餐流量 / 到期时间（`subscription-userinfo` 头） |
| 节点管理 | 节点列表、搜索 / 分组过滤、手动导入分享链接、TCP 测速、设置当前节点、**自定义节点名称**（订阅更新时自动保留） |
| 代理配置 | 支持**多端口**代理条目（新增 / 编辑 / 删除 / 独立开关），每条可设置监听地址、端口、用户名密码认证，并**指定独立出口节点**（不指定则跟随全局当前节点）；一键应用并重启核心；每个端口同一时间支持 SOCKS5 与 HTTP；**核心自启动**（服务启动时自动恢复代理，无需手动开启） |
| 运行日志 | 代理核心日志与服务日志实时查看 |

## 架构

```
┌──────────────────────────── fnOS (Debian) ────────────────────────────┐
│   Web 界面 (app/www, 原生 HTML/JS)                                    │
│        │  HTTP :15666                                                 │
│   Python 后端 (app/server, 纯标准库)                                   │
│        ├─ 订阅抓取与解析 (parsers/)                                    │
│        ├─ 配置生成 (core/config_gen.py)  → sing-box 配置 JSON          │
│        └─ 进程管理 (core/manager.py)      → 启停 sing-box              │
│                                              │                        │
│   sing-box (app/bin, 内置) ─── SOCKS5/HTTP 混合入站（多端口）          │
└───────────────────────────────────────────────────────────────────────┘
```

数据目录（`$TRIM_PKGVAR`）存放 `subscriptions.json`、`nodes.json`、`settings.json` 与日志。

## 目录结构

```
fn-socks/
├── manifest                 # fnOS 应用清单
├── ICON.PNG / ICON_256.PNG  # 应用图标（64 / 256）
├── LICENSE
├── config/
│   ├── privilege            # 权限声明（package 包用户运行）
│   └── resource
├── cmd/                     # 生命周期脚本：main / install_* / uninstall_* / upgrade_* / config_*
├── app/
│   ├── ui/config            # 桌面入口（iframe → :15666）
│   ├── www/                 # Web 前端
│   ├── server/              # Python 后端
│   └── bin/                 # sing-box 二进制（构建时下载，随 .fpk 分发）
├── tools/
│   ├── build.sh             # 下载/校验核心并调用 fnpack 打包
│   ├── build_icons.py       # 图标生成（纯标准库）
│   ├── fetch_core.py        # 下载并校验 sing-box 官方核心
│   └── run_dev.py           # 本地开发运行
└── tests/
    ├── test_parsers.py      # 解析器 / 配置生成单元测试
    ├── test_security.py     # 安全 / 存储 / Web 回归测试
    ├── test_regressions.py  # 节点身份 / 传输 / 认证回归测试
    ├── test_packaging.py    # 包清单 / 权限 / 图标 / 生命周期脚本测试
    ├── test_lifecycle.py    # 启动失败清理 / 停止进程复核回归测试
    ├── test_ui.py           # 前端 ID / 导航 / 响应式布局回归测试
    └── e2e_test.py          # 真实 sing-box 端到端测试
```

## 在 fnOS 上安装

> **重要**：请务必在 **Linux / macOS** 环境打包（`tools/build.sh`），不要直接在
> Windows 上用 fnpack 打包——Windows 文件系统没有 Unix 执行位，会导致包内
> `cmd/*` 脚本丢失可执行权限，飞牛安装时提示「执行脚本出错」。

1. 安装官方打包工具 `fnpack`（[下载](https://developer.fnnas.com/docs/cli/fnpack)），
   正式发布需使用 **1.3.3 及以上** 并先导入开发者证书：

   ```bash
   fnpack cert import -key developer.key -crt developer.crt
   fnpack cert status
   ```

   在 Linux 上执行：

   ```bash
   cd fn-socks
   # build.sh 会在缺少核心时自动下载并校验 sing-box 1.14.7（linux-amd64/arm64）
   ./tools/build.sh          # 默认签名，生成 fn-socks_<version>_x86.fpk
   ```

   仅本地调试、不准备上架时才可以关闭签名（**不能提交应用中心**）：

   ```bash
   FN_SOCKS_NOSIGN=1 ./tools/build.sh
   ```

   也可以手动准备核心后打包：

   ```bash
   python3 tools/fetch_core.py --dest app/bin
   fnpack build .
   ```

2. 将 `.fpk` 上传到飞牛系统：**应用中心 → 本地安装**，或 SSH 执行
   `appcenter-cli install-fpk fn-socks.fpk --volume 1`。

3. 安装时（见 `cmd/install_init`）：
   - 由 manifest 的 `install_dep_apps=python312` 自动安装官方 Python 运行时，
     应用内不再执行 `apt-get`；
   - 校验包内自带的 sing-box 核心（`app/bin/sing-box`，构建时已下载并校验，**安装时无需联网下载**）；
   - 从 1.0.4（root 运行）升级时，安装脚本会把 `$TRIM_PKGVAR` 数据目录迁移给应用包用户；
     若迁移失败，启动时会提示“数据目录不可写”。可在 SSH 中执行
     `sudo chown -R fn-socks /vol1/@appdata/fn-socks`（卷号按实际路径调整），再重新启动应用。

4. 打开应用（Web 端口 **15666**）→ **节点订阅 → 添加订阅** → 粘贴机场订阅链接 →
   更新；再到 **节点列表** 选择当前节点，在 **代理配置** 中启用并应用（SOCKS5 / HTTP 同一端口）。

> 平台说明：默认构建 **linux-amd64**（`manifest` 中 `platform=x86`）。在 ARM 设备上构建时，
> `fetch_core.py` 会根据本机架构下载 `linux-arm64`；如需交叉构建可显式传 `--arch arm64`。
> 打包前可用 `sing-box check` 校验生成的配置；应用在保存/应用配置时也会自动校验，校验失败不会覆盖现有可用配置。

## 本地开发 / 验证（无需 fnOS）

```bash
# 1. 单元测试（在仓库根目录执行；tests 已作为包）
python -m unittest discover -s tests -p "test_*.py" -v

# 2. 启动服务（需 Python 3.8+；首次启动会自动生成访问令牌）
python tools/run_dev.py --port 15666
# 浏览器打开 http://127.0.0.1:15666
# 本地开发若不想每次输入令牌，可显式关闭鉴权（仅限本机）：
#   FN_SOCKS_ALLOW_NO_AUTH=1 python tools/run_dev.py --port 15666 --no-auto-token

# 可选：指定 sing-box 二进制以启用真实代理
python tools/run_dev.py --core-path /path/to/sing-box
```

> 默认情况下 `--no-auto-token` 会被忽略：只有同时设置环境变量
> `FN_SOCKS_ALLOW_NO_AUTH=1` 才会真正关闭 Web 鉴权，避免生产环境误关。

## REST API 摘要

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/status` | 服务与核心状态 |
| GET/POST | `/api/subscriptions` | 订阅列表 / 添加订阅 |
| PUT/DELETE | `/api/subscriptions/{id}` | 修改 / 删除订阅 |
| POST | `/api/subscriptions/{id}/update` | 更新单个订阅 |
| POST | `/api/subscriptions/update_all` | 更新全部订阅 |
| GET | `/api/nodes` | 节点列表（支持 `sub_id` / `group` / `q` 过滤） |
| POST | `/api/nodes/import` | 导入分享链接 `{text, group}` |
| DELETE | `/api/nodes/{id}` | 删除节点 |
| PUT | `/api/nodes/{id}` | 自定义节点名称 `{name}`（空串恢复原始名称） |
| POST | `/api/nodes/{id}/select` | 设为当前节点 |
| POST | `/api/nodes/{id}/test` | TCP 测速 |
| GET/POST | `/api/config/proxies` | 代理条目列表 / 新增 |
| PUT/DELETE | `/api/config/proxies/{id}` | 修改 / 删除代理条目 |
| POST | `/api/config/proxies/apply` | 应用全部代理配置并重启核心 |
| GET | `/api/core/status` | 核心状态 |
| POST | `/api/core/start\|stop\|restart` | 核心控制 |
| GET | `/api/logs?source=core\|app` | 日志尾部 |

## 安全提示

- SOCKS5 / HTTP 协议本身不加密：监听地址请优先使用 `127.0.0.1`；对外暴露时务必设置用户名 / 密码。
- **Web 界面鉴权**：服务首次启动会自动生成访问令牌并写入 `$TRIM_PKGVAR/auth_token`（
  Python 后端 `_resolve_auth_token` 用 `secrets.token_urlsafe` 生成）。API 调用需在请求头携带：
  ```
  Authorization: Bearer <token>
  ```
  可通过 `--auth-token <口令>` 显式指定、或 `--auth-token-file <路径>` 从文件读取；
  `--no-auto-token` 默认被忽略，只有同时设置 `FN_SOCKS_ALLOW_NO_AUTH=1` 才会完全关闭鉴权
  （**仅本地 dev 用，存在严重安全风险**）。令牌文件权限为 `0600`，数据目录权限为 `0700`。
  安装后可执行 `/var/apps/fn-socks/cmd/main token` 查看令牌文件路径与内容；登录页也会显示实际路径。
  应用通过 `config/resource` 声明共享目录 `fn-socks`，启动时会把令牌副本写到
  `/vol1/@appshare/fn-socks/auth_token.txt`（随存储卷编号变化），方便在文件管理器中直接打开；
  **该副本权限为 `0600`，但仍包含管理后台凭据**；不要转发、截图或公开分享，并限制该共享目录的访问权限。
  若令牌文件不可读或为空，启动时会自动重建；无法写入时启动直接失败并在 `$TRIM_TEMP_LOGFILE` 给出明确错误，
  不会再出现“服务已启动但拿不到令牌”的情况。
  令牌比较使用 `hmac.compare_digest` 抗时序侧信道；登录失败会固定延迟 0.3 秒，降低暴力枚举速度。
- **CSRF 防护**：所有非简单 GET 方法请求在跨域情况下默认被拒；浏览器需带 `Origin/Referer` 同源
  或携带 `Authorization` 头方可通过。
- **SSRF 防护**：订阅抓取会拒绝指向私网 / 回环 / 链路本地 / 云元数据等不安全地址，
  并限制重定向次数（默认 ≤3 跳，每跳重新校验目标 IP）。
- **核心二进制白名单**：`PUT /api/settings` 仅允许将 `core_binary` 指向包内 `bin/` 或
  `/usr/local/bin`、`/usr/bin`、`/opt/sing-box` 等白名单目录中的 sing-box，防止任意命令执行。
  环境变量 `FN_SOCKS_BIN_WHITELIST`（路径分隔符为 `PATH` 分隔符）可扩展白名单。
- **凭据脱敏**：订阅 URL（常常包含机场 token）写入日志前会以 `scheme://host/***` 形式脱敏；
  `GET /api/config/socks` 旧版接口不再返回明文 `password`，仅暴露 `has_password` 布尔位。
- **完整性校验**：`tools/fetch_core.py` 按版本内置 sha256 校验下载的官方核心，并生成
  `app/bin/sing-box.sha256`；`build.sh` 与 `install_init` 都会再次校验，校验失败拒绝打包/安装。

## 与 PassWall2 的对应关系

| PassWall2 (OpenWrt) | 本应用 |
| --- | --- |
| `subscribe.lua`（订阅解析） | `app/server/parsers/` + `subscriptions.py` |
| `config socks` / `node_socks_port` | `settings.json → proxies`（多端口，默认 1080） |
| `util_sing-box.lua gen_config` | `app/server/core/config_gen.py` |
| `app.sh run_socks` | `app/server/core/manager.py` |
| UCI 配置库 | JSON 存储（`$TRIM_PKGVAR`） |

## 已知限制

- Clash YAML 由内置轻量解析器处理（优先使用系统 PyYAML），极少数复杂写法可能解析失败。
- 未实现 PassWall2 的透明代理 / iptables 分流 / ACL 等 OpenWrt 特有能力，本应用聚焦「订阅 + 代理」。
- sing-box 已不再支持 mKCP 传输：含 `network: kcp` 的节点会在生成配置时明确报错并拒绝应用，
  不会静默回退直连（避免误以为流量已走代理）。其他传输参数以 `sing-box check` 结果为准。

## License

MIT
