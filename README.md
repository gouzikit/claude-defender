<div align="center">

<img width="1920" alt="Claude Defender" src="assets/banner.jpg" />

# Claude Defender

**Claude Code 多账号网络隔离、出口校验与工作区沙箱工具（CLI + Agent Skill）**

<p>
  <a href="https://github.com/gouzikit/claude-defender/stargazers"><img alt="GitHub Stars" src="https://img.shields.io/github/stars/gouzikit/claude-defender?style=social" /></a>
  <a href="https://github.com/gouzikit/claude-defender/network/members"><img alt="GitHub Forks" src="https://img.shields.io/github/forks/gouzikit/claude-defender?style=social" /></a>
  <a href="https://github.com/gouzikit/claude-defender/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/gouzikit/claude-defender?style=flat-square&color=10B981" /></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" /></a>
  <img alt="Node.js 18+" src="https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square" />
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/Deps-0-0EA5E9?style=flat-square" />
</p>

<p>
  <b>简体中文</b> · <a href="README.en.md">English</a> ·
  <a href="https://gouzikit.github.io/claude-defender/">在线配置生成</a> ·
  <a href="CHANGELOG.md">更新日志</a> ·
  <a href="https://github.com/gouzikit/claude-defender/discussions">讨论区</a>
</p>

</div>

Claude Defender 用于给多个 Claude Code 账号做独立出口和目录隔离，支持 Windows、macOS、Linux、Docker 及海外 VPS。核心脚本只用 Node.js 标准库，没有 npm 依赖，既可以直接在终端跑，也可以装成 Agent Skill 让 AI 按步骤帮你检查和配置。

<p align="center"><b>官方推荐网关 · Gouzi API</b></p>

<p align="center">
  <a href="https://gouziapi.com">
    <img src="assets/gouziapi-banner-zh.png" width="760" alt="Gouzi API：原生多协议 AI 模型聚合网关" />
  </a>
</p>

<p><sub>作者自营的 <a href="https://gouziapi.com"><b>Gouzi API</b></a>（<code>gouziapi.com</code>）：硅谷直连多协议聚合网关，给 Claude Code、Codex CLI 和 Cursor 用。Anthropic（<code>/v1/messages</code>）、OpenAI、Gemini 走各自原生通道，透传提示词缓存和思考签名，双上游自动热备。开业汇率 <b>¥6.0 = $1.00</b>，¥6 起充，无月费，支持支付宝直充。</sub></p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#部署模式">部署模式</a> ·
  <a href="#核心机制">核心机制</a> ·
  <a href="#常用命令">常用命令</a> ·
  <a href="#文档索引">文档索引</a> ·
  <a href="#常见问题">常见问题</a> ·
  <a href="#-请作者喝杯咖啡">赞助支持</a>
</p>

<p align="center">
  <img width="860" alt="Claude Defender Terminal Audit" src="assets/demo-terminal.svg" />
</p>

---

## 快速开始

### 方式一：装成 Agent Skill（推荐）

支持 Claude Code、Antigravity、Codex、Cursor：

```bash
npx skills add gouzikit/claude-defender
```

装好后直接让 AI 帮你跑只读体检和配置即可。默认先体检、先 `--dry-run`，不会未经确认改动你的网络或浏览器。

### 方式二：直接跑本地 CLI（需 Node.js 18+）

```bash
git clone https://github.com/gouzikit/claude-defender.git
cd claude-defender

# 1. 只读体检并打开暗色 HTML 报告（不修改任何文件）
node scripts/claude-defender.mjs audit --ports 7898,7901 --html --open

# 2. 交互式配置向导（引导选本机 / VM / VPS 模式）
node scripts/claude-defender.mjs wizard

# 3. 可选：给所有 ~/.claude* 目录装上工作区目录沙箱 Hook
node scripts/workspace-sandbox-guard.mjs install --apply
```

不想装到本地，也可以直接在 [在线配置页](https://gouzikit.github.io/claude-defender/) 生成 Clash Verge Rev / Mihomo 的防泄露扩展脚本（纯前端计算，不上传代理信息）。

---

## 部署模式

按你的设备情况挑一种就行，各模式的完整参数和排查说明都在对应文档里：

| 模式 | 适合谁 | 起步入口 | 详细文档 |
| :--- | :--- | :--- | :--- |
| **本机多槽位** | 主力机日常跑 1–10 个号，切换最快 | `install/local-setup.ps1` / `install/local-setup.sh` | [本机多槽位架构](skills/claude-defender/references/architecture-routes.md) |
| **Docker 隔离舱** | 已装 Docker / OrbStack，想按容器隔开环境 | `install/docker/docker-launch.sh` / `.ps1` | [虚拟机与容器指南](skills/claude-defender/references/vm-isolation-guide.md) |
| **Linux 虚拟机** | 宿主机残留复杂，需要独立 OS 指纹与快照 | `sudo bash install/vm-bootstrap.sh` | [虚拟机与容器指南](skills/claude-defender/references/vm-isolation-guide.md) |
| **海外独立 VPS** | 24/7 远端运行或原生住宅 VPS 落地 | `sudo bash install/vps-bootstrap.sh` | [海外 VPS 实战指南](skills/claude-defender/references/vps-remote-guide.md) |

> 本仓库不包含任何硬编码 IP 或凭据。账号与端口映射只存在本机 `~/.claude-defender/accounts.json`（POSIX 默认 `0600`）。

---

## 核心机制

- **一号一出口 + Fail-Closed 门禁**：每个账号绑定独立 `CLAUDE_CONFIG_DIR` 和本地端口。启动前先实测 TCP、真实出口 IP、地区、同机撞 IP 和公网 IPv6，任一项不通过直接拦下，不回退到默认网络。
- **零调试通道隔离浏览器**：为每个账号拉起独立 `--user-data-dir`，强制关闭后台常驻、Edge Startup Boost、非代理 WebRTC UDP，并按出口 IP 对齐时区和语言。Windows 默认不用 `--remote-debugging-pipe`，改用 TCP 四元组 + `Win32_Process` 父子进程树与创建时间鉴权，避免被 Google OAuth 拦截并防止 PID 复用。
- **双跳代理与防泄露桥接**：`socks5-http-bridge.mjs` 把 `socks5h://` 或带账密的 HTTP 代理转成本地 HTTP 入口（解决 Claude CLI 报 `UnsupportedProtocol` 与密码进环境变量）；支持 `--front-port` 走独立 AI 前置端口两跳拨号，硬编码禁止借道日常端口（`7890–7904`），住宅代理断开直接返回 `502`。
- **工作区目录沙箱**：`workspace-sandbox-guard.mjs` 作为 `PreToolUse` Hook 运行，把每次会话锁在当前项目和允许目录内，拦截跨账号翻目录（`.claude-*`、`.codex-*`、`.agy-homes`、`.ssh`）与悬空符号链接。
- **三级权限边界**：只读体检（Tier 0）可直接执行；用户目录配置（Tier 1）先自动备份 `.bak-*` 再写；改系统时区、关 IPv6、重载代理核心或动运行中浏览器（Tier 2）必须先确认。

近期版本改动（含 v1.5 / v1.6 详细升级）见 [CHANGELOG.md](CHANGELOG.md) 和 [SECURITY-HARDENING-1.5.1.md](SECURITY-HARDENING-1.5.1.md)。

---

## 常用命令

```bash
# 核心 CLI：node scripts/claude-defender.mjs <子命令>
audit --ports 7898,7901 --html --open          # 只读体检与评分报告
probe --proxy http://127.0.0.1:7898,http://127.0.0.1:7901   # 实测出口 IP 与防撞检测
gate  --proxy http://127.0.0.1:7901 --peers http://127.0.0.1:7898  # 启动前门禁（0 通过 / 1 失败 / 2 撞 IP）
clash --in proxies.txt --out Script.js --save-manifest      # 生成 Clash 防 DNS/IPv6 泄露脚本
harden [--browser] [--dry-run]                 # 关闭 CLI 遥测，可选加固浏览器 DoH/WebRTC
browser --slot 2 --strict --auto-tz            # 拉起账号 2 专属隔离浏览器
run --slot 2 --strict --auto-tz --tool claude  # 过门禁启动账号 2 专属 Claude Code
install-hook --apply                           # 安装 SessionStart 防手滑哨兵 Hook
cleanup --slot 2 --dry-run                     # 废弃槽位可逆归档至 ~/.claude-defender/archive/
killswitch-plan                                # 生成三平台禁 IPv6 与防火墙规则（含回滚）
```

配套专项脚本（位于 `scripts/`）：

| 脚本 | 用途 |
| :--- | :--- |
| `socks5-http-bridge.mjs` | 本地回环 HTTP 桥接器（支持 `--upstream-file` 与 `--front-port` 双跳） |
| `workspace-sandbox-guard.mjs` | 三端统一 `PreToolUse` 工作区目录沙箱 Hook 与策略管理 |
| `whitelist-ipv4-guard.mjs` | 远端双栈 SSH 客户端侧 IPv4-Only DoH 守卫 |
| `sync-tier-whitelist.mjs` | 按套餐（`Max 20x > Max 5x > Pro`）自动分配白名单出口 |
| `vps-exit-audit.mjs` | VPS 基线、Docker 挂载防泄露、多槽位出口与退租清盘审计 |

运行自动化测试：

```bash
node --test scripts/claude-defender.test.mjs
```

---

## 文档索引

| 主题 | 文档 |
| :--- | :--- |
| 本机多槽位架构与终端快捷命令 | [architecture-routes.md](skills/claude-defender/references/architecture-routes.md) |
| 混合白名单双跳 SSH 与套餐同步 | [hybrid-whitelist-and-speed.md](skills/claude-defender/references/hybrid-whitelist-and-speed.md) |
| 工作区目录沙箱（CLI / Loop / VPS） | [workspace-sandbox-guide.md](skills/claude-defender/references/workspace-sandbox-guide.md) |
| Docker 与轻量化 Linux 虚拟机隔离 | [vm-isolation-guide.md](skills/claude-defender/references/vm-isolation-guide.md) |
| 海外独立 VPS 部署与 Docker 共存 | [vps-remote-guide.md](skills/claude-defender/references/vps-remote-guide.md) |
| 出口 IP 鉴真、多源体检与真家宽 VPS 落地 | [ip-selection-and-audit.md](skills/claude-defender/references/ip-selection-and-audit.md) |
| 全机 IPv4-Only 与防火墙 Kill-Switch | [firewall-and-ipv4.md](skills/claude-defender/references/firewall-and-ipv4.md) |
| 账号冷启动、订阅与封号恢复 | [account-lifecycle-and-recovery.md](skills/claude-defender/references/account-lifecycle-and-recovery.md) |
| 防封红线与高频排障 | [redlines-and-checklist.md](skills/claude-defender/references/redlines-and-checklist.md) |

---

## 常见问题

<details>
<summary><b>登录报 <code>Couldn't verify your browser</code> 或人机验证一直转圈？</b></summary>

确认是用 `browser --slot <名> --strict` 打开的独立目录 Chrome，而不是复用主浏览器进程；同时确认 `challenges.cloudflare.com`、`fpjs.io`、`cloudflare-dns.com` 和 `claude.ai` 走同一个静态出口。

</details>

<details>
<summary><b>DNS 检测出现国内运营商或香港节点（HKG）？</b></summary>

通常是 Clash 没开 `respect-rules: true`，或者规则漏了 `chrome.cloudflare-dns.com`。用 `clash` 子命令重新生成脚本后，访问 `https://chrome.cloudflare-dns.com/cdn-cgi/trace` 核对 `loc` 和 `colo` 是否落在出口同区。

</details>

<details>
<summary><b>某个号被封后怎么清干净，避免连坐其他号？</b></summary>

先用 `cleanup --slot <槽位> --dry-run` 预演，确认后加 `--apply` 归档该槽位（不动其他槽位），同步清掉系统凭据管理器对应记录并换新静态 ISP。完整步骤见 [account-lifecycle-and-recovery.md](skills/claude-defender/references/account-lifecycle-and-recovery.md)。

</details>

---

## ☕ 请作者喝杯咖啡

项目由个人业余维护，如果帮到了你，欢迎通过爱发电请喝杯咖啡，或顺手试试作者自营的 API 网关。

<table>
<tr>
<td align="center" width="50%">
<a href="https://afdian.com/a/gouzikit" target="_blank">
<img src="assets/afdian-button.png" width="260" alt="在爱发电支持 GouziKit" />
</a><br />
<b>爱发电 · <a href="https://afdian.com/a/gouzikit">afdian.com/a/gouzikit</a></b>
</td>
<td align="center" width="50%">
<a href="https://gouziapi.com" target="_blank">
<img src="assets/gouziapi-banner-zh.png" width="320" alt="Gouzi API" />
</a><br />
<b>作者中转站 · <a href="https://gouziapi.com">gouziapi.com</a></b>
</td>
</tr>
</table>

---

## 致谢与配套

- 配套工作台：[Loop（回环）](https://github.com/gouzikit/loop) — 个人多账号 AI 编程调度控制台，可直接复用本项目的独立端口与沙箱规则。
- 参考与致敬：[Claude-Guardian](https://github.com/Claude-Guardian/Claude-Guardian)、[Claude-Cage](https://github.com/Lee-xeo/Claude-Cage)、[GoldCage](https://github.com/jidouqie/goldcage)、[claude-swap](https://github.com/realiti4/claude-swap)、[cprof](https://github.com/dcotelo/cprof)、[Claude-Shield](https://github.com/CACEB001/Claude-Shield)、[Claudeasy](https://github.com/Pluviobyte/claudeasy)。
- 社区交流：[LINUX DO](https://linux.do) — 感谢社区佬友的真实反馈与排障思路。

---

## ⭐ Star History

<a href="https://www.repostars.dev/?repos=gouzikit%2Fclaude-defender&theme=ocean">
  <img alt="Star History Chart" src="https://www.repostars.dev/api/embed?repo=gouzikit/claude-defender&theme=ocean" />
</a>

---

## 许可

基于 [MIT License](LICENSE) 开源。本工具仅用于改善个人合法订阅账号的网络隔离与环境卫生，请遵守对应服务商的使用条款。
