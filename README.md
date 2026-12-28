<div align="center">

<img width="1920" alt="Claude Defender — Multi-Account Isolation & Anti-Ban Shield" src="assets/banner.jpg" />

# 🛡️ Claude Defender

**多账号独立出口、工作区沙箱与启动前安全检查，适用于本机、虚拟机和独立 VPS。**

交互式新手向导 · 三大模式一键脚本 · 1 账号 1 静态住宅 IP · 证据门禁 Fail-Closed · DNS / WebRTC / QUIC / IPv6 / 遥测全防泄露 · 分级授权

<p>
  <a href="https://github.com/gouzikit/claude-defender/stargazers"><img alt="GitHub Stars" src="https://img.shields.io/github/stars/gouzikit/claude-defender?style=flat-square&logo=github&color=E8956B" /></a>
  <a href="https://github.com/gouzikit/claude-defender/actions/workflows/ci.yml"><img alt="CI Status" src="https://img.shields.io/github/actions/workflow/status/gouzikit/claude-defender/ci.yml?style=flat-square&logo=githubactions&logoColor=white&label=CI" /></a>
  <a href="https://github.com/gouzikit/claude-defender/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/gouzikit/claude-defender?style=flat-square&color=10B981" /></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" /></a>
  <img alt="Node.js 18+" src="https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white" />
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/Dependencies-0-0EA5E9?style=flat-square" />
  <img alt="Agent Skill Ready" src="https://img.shields.io/badge/Agent%20Skill-Ready-8B5CF6?style=flat-square" />
</p>

<p>
  <b>支持平台</b>&nbsp;
  <img alt="Windows" src="https://img.shields.io/badge/Windows-0078D4?style=flat-square&logo=windows&logoColor=white" />
  <img alt="macOS" src="https://img.shields.io/badge/macOS-000000?style=flat-square&logo=apple&logoColor=white" />
  <img alt="Linux" src="https://img.shields.io/badge/Linux-334155?style=flat-square&logo=linux&logoColor=white" />
  <img alt="Docker" src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white" />
</p>

<p>
  <b>防护矩阵</b>&nbsp;
  <img alt="Clash Verge Rev" src="https://img.shields.io/badge/Clash%20Verge%20Rev-6C5CE7?style=flat-square" />
  <img alt="Mihomo" src="https://img.shields.io/badge/Mihomo-0F766E?style=flat-square" />
  <img alt="Fail-Closed Gate" src="https://img.shields.io/badge/Gate-Fail--Closed-16A34A?style=flat-square" />
  <img alt="IPv4 Only" src="https://img.shields.io/badge/IPv4__ONLY-Policy-16A34A?style=flat-square" />
  <img alt="Cloudflare DoH" src="https://img.shields.io/badge/DNS-Cloudflare%20DoH-F38020?style=flat-square&logo=cloudflare&logoColor=white" />
  <img alt="WebRTC Shield" src="https://img.shields.io/badge/WebRTC-No%20UDP%20Leak-0284C7?style=flat-square" />
  <img alt="Auto-TZ" src="https://img.shields.io/badge/Timezone-Auto%20Sync-0D9488?style=flat-square" />
  <img alt="Anti-Telemetry" src="https://img.shields.io/badge/Telemetry-Disabled-DC2626?style=flat-square" />
</p>

<p>
  <b>简体中文</b> · <a href="README.en.md">English</a> ·
  <a href="https://gouzikit.github.io/claude-defender/">🌐 在线交互体验台</a> ·
  <a href="https://github.com/gouzikit/claude-defender/discussions">💬 社区答疑</a> ·
  <a href="CHANGELOG.md">更新日志</a>
</p>

<p align="center"><b>官方推荐网关 · Gouzi API</b></p>

<p align="center">
  <a href="https://gouziapi.com">
    <img src="assets/gouziapi-banner-zh.png" width="760" alt="Gouzi API：原生多协议 AI 模型聚合网关，专为 Claude Code / Codex 打造" />
  </a>
</p>

<p align="left"><sub>推荐作者自营的 <a href="https://gouziapi.com"><b>Gouzi API</b></a>（<code>gouziapi.com</code>）—— 专为 Claude Code、Codex CLI、Cursor 与生产级应用打造的硅谷直连多协议聚合网关。Anthropic（<code>/v1/messages</code>）、OpenAI 与 Gemini 严格拆分原生通道、不降级转译，完整透传提示词缓存与思考签名，双上游自动熔断热备；开业特惠 <b>¥6.0 兑 $1.00</b> 站内额度，¥6 起充无月费，支持支付宝官方直充，替换 Base URL 三步即用。</sub></p>

<p>
  <img width="880" alt="Claude Defender Live Terminal Audit Demo" src="assets/demo-terminal.svg" />
</p>

<p>
  <a href="#-30-秒选模式小白直达">30 秒选模式</a> ·
  <a href="#-三大模式一键安装指南">一键安装</a> ·
  <a href="#-为什么选-claude-defender">核心亮点</a> ·
  <a href="#-核心架构与防护拓扑">防护拓扑</a> ·
  <a href="#-不可逾越的底线">防封底线</a> ·
  <a href="#-分级授权机制">分级授权</a> ·
  <a href="#-全套脚本与-cli-命令速查">命令速查</a> ·
  <a href="#-常见问题与排障">排障手册</a> ·
  <a href="#-请作者喝杯咖啡">赞赏支持</a>
</p>

</div>

---

**Claude Defender** 是一套面向实战的 **Claude / Claude Code 多账号防封与全链路隔离套件**，无论你是零基础新手还是重度多账号开发者，都能在几分钟内跑通完整防泄露体系：

<table>
  <tr>
    <td width="230" align="center">
      <img src="assets/mascot.jpg" alt="Claude Defender Mascot" width="210" />
    </td>
    <td>
      <ul>
        <li>🤖 <b>Agent Skill 模式</b>（<code>skills/claude-defender/</code>）：原生适配 Antigravity、Claude Code、Codex、Cursor，AI 按「四维评估 → 只读体检 → 路线选型 → 分级实施 → 证据门禁验收」全程带你落地。</li>
        <li>🧙 <b>新手交互向导 + 三大模式一键脚本</b>（<code>wizard</code> + <code>install/</code>）：不会背命令也能一步到位，覆盖 <b>本机多槽位（Win/macOS/Linux）</b>、<b>Docker / 轻量化虚拟机</b>、<b>海外独立 VPS</b>，全部支持 <code>--dry-run</code> 安全预演。</li>
        <li>⚡ <b>零依赖核心 CLI</b>（<code>scripts/claude-defender.mjs</code>）：仅依赖 Node.js 18+ 内置模块，零 <code>npm install</code>，内置体检评分与 HTML 仪表盘、Fail-Closed 门禁、Clash 防泄露脚本生成、<code>SessionStart</code> 哨兵 Hook 与可逆归档清理。</li>
        <li>🛡️ <b>v1.2 混合白名单增强套件</b>（<code>whitelist-ipv4-guard.mjs</code> + <code>sync-tier-whitelist.mjs</code>）：支持双跳 SSH 白名单直连/机场双分支端到端自动优选、本地 DoH Type A 守卫彻底根治远端双栈 IPv6 漂移、以及按套餐（<code>Max 20x &gt; Max 5x &gt; Pro</code>）自动独占白名单端口（见 <a href="skills/claude-defender/references/hybrid-whitelist-and-speed.md">混合架构实战指南</a>）。</li>
        <li>🚀 <b>v1.3 海外 VPS 生产级防封套件</b>（<code>socks5-http-bridge.mjs</code> + <code>vps-exit-audit.mjs</code> + 升级版 <code>vps-bootstrap.sh</code>）：零依赖本地 HTTP 桥接器彻底解决 <code>socks5://</code> 在 Claude CLI 报 <code>UnsupportedProtocol</code> 与账密暴露、远端 DNS 解析零泄露、Docker 辅助共存（<code>aux.slice</code> 资源总闸 + 独立 <code>nftables</code> 表拦截容器访问静态住宅 IP + 挂载审计），以及覆盖登录/查额度/到期清盘的完整实战手册（见 <a href="skills/claude-defender/references/vps-remote-guide.md">VPS 远端防封实战指南</a>）。</li>
        <li>🔒 <b>v1.5.1 红队加固工作区沙箱 &amp; 出站硬化</b>（<code>workspace-sandbox-guard.mjs</code> + <code>socks5-http-bridge.mjs</code>）：全匹配 <code>matcher: "*"</code> + <code>PreSkillShellCommand</code> + <code>onFailure: "block"</code>，支持 <code>trustedMcpTools</code> 白名单、阻断 <code>ReadMcpResourceTool</code>、<code>WebFetch</code> 私网/回环/云元数据/IPv6 SSRF（零本地 DNS 泄露）、环境变量展开、<code>git -C</code>、<code>node -e</code> 与跨槽位凭据读取；本地桥接器新增每实例随机 <code>Proxy-Authorization</code> 鉴权、并发/空闲超时与异常退出联动杀子进程（详见 <a href="SECURITY-HARDENING-1.5.1.md">v1.5.1 安全加固说明</a> 与 <a href="skills/claude-defender/references/workspace-sandbox-guide.md">工作区沙箱指南</a>）。</li>
        <li>🧭 <b>v1.5.2 出口 IP 鉴真 &amp; 真家宽 VPS 落地工程手册</b>（<code>references/ip-selection-and-audit.md</code>）：完整沉淀 4 步 RDAP/ASN/Netname/PTR + <code>/24</code> 邻段真假家宽鉴真法、多源交叉验货工具箱（打破单一 IPQS 焦虑）、Ubuntu 24.04 <code>ssh.socket</code> 高位端口 + <code>01-*</code> First-Match 加固 + <code>Match User</code> 最小转发权限 SSH 账户、<code>fallback</code> 优于 <code>url-test</code> 前置实测，以及 Persona/Portal KYC 与美东/美西跨时区混排指南。</li>
        <li>🌐 <b>v1.6.0 零调试通道隔离浏览器 &amp; 单 AI 专用前置双跳引擎</b>（<code>claude-defender.mjs</code> + <code>socks5-http-bridge.mjs</code> + <code>workspace-sandbox-guard.mjs</code>）：Windows 默认采用 <b>零 <code>--remote-debugging-pipe</code> + 进程树启动时间单调校验</b>（彻底解决 Google OAuth 拦自动化浏览器、防 PID 复用，兼容 Chrome/Brave/Edge 并禁用后台常驻与 Edge Startup Boost）；本地桥接器新增 <code>--front-port</code> 单 AI 专用前置双跳拨号（严格禁用 <code>7890–7904</code> 日常/专线端口，住宅代理账密绝不写入 Clash）；工作区沙箱显式保护命名 <code>~/.codex-*</code> 与 <code>~/.agy-homes</code> 并对不可验证路径与悬空符号链接执行 Fail-Closed。</li>
      </ul>
    </td>
  </tr>
</table>

> [!IMPORTANT]
> **隐私零残留承诺**：本仓库不含任何硬编码 IP、账号凭据或个人信息。所有本地端口映射清单仅存于用户本机 `~/.claude-defender/accounts.json`（POSIX 自动设为 `0600` 权限）。

---

## ⚡ 新手 3 分钟保姆级 How-To（不用记任何命令）

刚接触多账号隔离、不知道从哪一步下手？按下面 **3 步** 走，最快 3 分钟即可跑通并看到绿灯体检报告：

1. **最省事玩法（让 AI 自己替你配，0 记忆成本）**
   ```bash
   npx skills add gouzikit/claude-defender
   ```
   装完直接在 Claude Code / Cursor / Codex / Antigravity 里对 AI 说：
   > **「帮我用 claude-defender 体检当前环境，并按我的需求配置多账号隔离与工作区沙箱」**  
   AI 会自动先做只读体检，所有改动都先走 `--dry-run` 预演、经你确认再执行。

2. **零安装在线生成配置（30 秒拿到防泄露 Clash 脚本）**  
   直接打开免安装在线页 👉 **[https://gouzikit.github.io/claude-defender/](https://gouzikit.github.io/claude-defender/)**（纯前端本地计算，不上传任何代理信息），勾选你的隔离路线、粘贴端口规划，一键导出 Clash Verge Rev / Mihomo 防 DNS/IPv6 泄露扩展脚本。

3. **登号前跑一遍可视化体检（绿灯全过再启动）**
   ```bash
   # 生成暗色 HTML 安全评分报告并自动在浏览器打开（100% 只读，不改任何配置）
   node scripts/claude-defender.mjs audit --ports 7898,7901 --html --open

   # 可选：为本机所有 ~/.claude* 槽位装上工作区目录沙箱（防止 AI 越界乱翻目录）
   node scripts/workspace-sandbox-guard.mjs install --apply
   ```

---

## 🎯 30 秒选模式（小白直达）

不确定选哪种？看下面 3 行直接对号入座：

| 你的使用场景 | 推荐模式 | 资源开销 | 隔离等级 | 小白起步命令（复制即用） |
| :--- | :--- | :---: | :---: | :--- |
| **主力电脑日常开发，跑 1~10 个账号，想直接改本机代码、切换最快** | 🅰️ **本机多槽位强隔离**（默认推荐） | 极低 | ⭐⭐⭐⭐ | `node scripts/claude-defender.mjs wizard` 或 `install/local-setup.ps1` / `.sh` |
| **本机装过很多杂软件、或同机已多次触发连坐风控，需要 OS 级物理隔离** | 🅱️ **轻量化虚拟机 / Cage 模式** | 中（2~4G 内存） | ⭐⭐⭐⭐⭐ | 客机内跑 `sudo bash install/vm-bootstrap.sh` |
| **需要 24/7 后台无人值守、手机随时远控、或想要纯海外原生环境** | 🅲 **海外独立 VPS / 远端开发机** | 本机 0 开销 | ⭐⭐⭐⭐⭐ | VPS 内跑 `sudo bash install/vps-bootstrap.sh` |

> [!TIP]
> **完全不想敲任何配置命令？** 一行安装为 Agent Skill，支持主流 AI 编码助手：
> ```bash
> # Claude Code / Antigravity / Codex / Cursor 通用标准安装
> npx skills add gouzikit/claude-defender
> ```
> <details>
> <summary>📦 查看各 AI 工具免插件 / 手动加载方式（Antigravity · Claude Code · Codex · Cursor）</summary>
>
> - **Antigravity / Claude Code / Codex**：将本仓库 `skills/claude-defender/` 复制到 `~/.agents/skills/claude-defender/`（或 `~/.claude/skills/claude-defender/`）即可自动发现触发。
> - **Cursor**：将 `skills/claude-defender/SKILL.md` 与 `scripts/` 放入项目 `.cursor/skills/claude-defender/`，或直接 `@skills/claude-defender/SKILL.md` 引用。
> - **安装后直接对 AI 说**：*「用 claude-defender 体检我的电脑，并帮我按最适合的模式配好防封环境」*。
>
> </details>

---

## 🚀 三大模式一键安装指南

先克隆仓库（零依赖，仅需 **Node.js >= 18**；VM / VPS 脚本会自动帮你装好 Node.js 20+）：

```bash
git clone https://github.com/gouzikit/claude-defender.git
cd claude-defender
```

### 🧙 通用最简入口：交互式新手向导（Win / macOS / Linux 通用）

```bash
node scripts/claude-defender.mjs wizard
```

阶段一安全边界和文件凭据用法见 [SECURITY-HARDENING-1.5.1.md](SECURITY-HARDENING-1.5.1.md)。

向导会自动做完只读体检，让你选择 `1 / 2 / 3` 对应模式，按提示粘贴代理或选定参数即可全自动生成配置与快捷命令。

---

### 🅰️ 模式 A：本机多槽位强隔离（Windows / macOS / Linux 一键装配）

> 适用：主力开发机，**1 账号 = 1 独立本地端口 = 1 静态住宅 ISP + 1 独立 Chrome 目录 + 1 独立 `~/.claude-N`**。

#### 第 1 步：准备你的静态住宅 ISP 列表（可选）
直接复制示例文件 `cp examples/proxies.example.txt proxies.txt`（每行一条，凭据只保存在权限受限的本地文件，**严禁提交 Git**）：
```text
http://<proxy-host-1>:20001
http://<proxy-host-2>:20002
socks5://<proxy-host-3>:20003
```

#### 第 2 步：运行一键装配脚本（自动检测环境 + 生成 Clash 脚本 + 关遥测 + 装快捷命令 + 体检）

**Windows（PowerShell）：**
```powershell
# 先只读预演确认（可选）
powershell -ExecutionPolicy Bypass -File install\local-setup.ps1 -ProxiesFile .\proxies.txt -DryRun

# 正式一键装配（自动向 $PROFILE 写入 claude1 / claude2 / claude-web / claude-audit）
powershell -ExecutionPolicy Bypass -File install\local-setup.ps1 -ProxiesFile .\proxies.txt
```

**macOS / Linux（Bash / Zsh）：**
```bash
# 先只读预演确认（可选）
bash install/local-setup.sh --proxies ./proxies.txt --dry-run

# 正式一键装配（自动向 ~/.zshrc 或 ~/.bashrc 写入快捷命令）
bash install/local-setup.sh --proxies ./proxies.txt
```

#### 第 3 步：导入 Clash 并开始日常使用
1. 将生成的 `~/.claude-defender/Script.js` 粘贴到 **Clash Verge Rev → 订阅 → 右键「全局扩展脚本」**，保存并重启核心。
2. 如需加固主 Chrome / Edge 的 DoH 与 WebRTC，彻底关闭浏览器后执行一次：`node scripts/claude-defender.mjs harden --browser`。
3. 重新打开终端，直接用一键快捷命令日常切换（支持**按项目目录自动选号** + **防手滑哨兵 Hook**）：
   ```bash
   claude-audit              # 一键体检（加 --html --open 生成暗色可视化体检仪表盘！）
   claude-web 2              # 过严格门禁 + 自动对齐时区语言，打开账号 2 独立隔离 Chrome
   claude2                   # 过严格门禁 + 独立配置目录，启动账号 2 专属 Claude Code
   claude-auto               # 自动读取当前目录/父目录 .claude-slot，走到哪切到哪绝不串号
   ```
4. **推荐开启防手滑哨兵 Hook**（就算忘了敲 `claude2` 直接敲原生 `claude`，会话启动瞬间也会自动报警）：
   ```bash
   node scripts/claude-defender.mjs install-hook --apply
   ```

📖 完整架构与调度面板集成见 [architecture-routes.md](skills/claude-defender/references/architecture-routes.md)。

---

### 🅱️ 模式 B：轻量化虚拟机 / Docker 隔离舱（二选一）

> 适用：宿主机环境复杂或曾多次连坐风控，需要 **容器级或 OS 级** 彻底隔离。

#### B1 · 轻量 Docker 一机多开隔离舱（最轻，已装 Docker / OrbStack 推荐）
每容器随机主机名 + 独立配置卷 + 禁 IPv6 + 仅挂载单项目目录 + 启动强制过 Fail-Closed 门禁：

```bash
# macOS / Linux 一键启动账号 2 隔离舱（加 --dry-run 可预演）
bash install/docker/docker-launch.sh --slot 2 --proxy http://host.docker.internal:7901 --project /path/to/app

# Windows PowerShell 一键启动账号 2 隔离舱
powershell -ExecutionPolicy Bypass -File install\docker\docker-launch.ps1 -Slot 2 -Proxy http://host.docker.internal:7901 -ProjectDir C:\my-app

# 或使用 docker-compose 一机多开
docker compose -f install/docker/docker-compose.yml run --rm slot-1
docker compose -f install/docker/docker-compose.yml run --rm slot-2
```

#### B2 · 完整 Linux 虚拟机一键初始化（Hyper-V / VMware / UTM / KVM）

```bash
# 先预演确认将执行的全部系统操作（不修改系统）
sudo bash install/vm-bootstrap.sh --proxy http://192.168.122.1:7898 --tz America/New_York --enable-killswitch --dry-run

# 正式一键初始化：
# 自动装 Node 20 + tmux + 对齐时区/locale + 禁 IPv6 + 可选 UFW 仅放行宿主机单端口 + 绑定槽位 + 跑门禁验收
sudo bash install/vm-bootstrap.sh --proxy http://192.168.122.1:7898 --tz America/New_York --enable-killswitch --install-claude
```

> 💡 **强烈建议**：脚本跑完、**尚未登录任何账号前**，立刻在虚拟化软件里打一张「干净基线快照」，后续秒级恢复。

#### 2. 多账号克隆 VM 必跑：一键防撞指纹重置

从模板克隆出第 2、3 台虚拟机后，直接用脚本一键重置 `machine-id`、SSH Host Keys、主机名，并自动归档可能残留的旧 `.claude*` 目录：

```bash
sudo bash install/vm-reset-identity.sh --hostname dev-slot-2
```
随后在虚拟化软件网卡设置中点击「**重新生成 MAC 地址**」并重启即可绑定全新静态 ISP。

📖 详细虚拟化选型、宿主机目录最小挂载与 MCP 边界见 [vm-isolation-guide.md](skills/claude-defender/references/vm-isolation-guide.md)。

---

### 🅲 模式 C：海外独立 VPS / 远端开发机（Ubuntu / Debian 一键部署）

> 适用：需要 24/7 后台无人值守、VS Code / Cursor Remote-SSH 远端开发、或 Tailscale 手机随时接管。

#### 1. 在 VPS 内一键装配（支持原生住宅 VPS / 云主机外挂 ISP 双模式）

```bash
# 情况 1：原生双 ISP / 静态住宅 VPS（直出即干净 IP）
sudo bash install/vps-bootstrap.sh --mode native --enable-ufw --harden-ssh --install-claude

# 情况 2：高配机房 VPS + 外挂静态住宅 ISP + Docker 辅助共存（方案 C：账号走原生隔离，FFmpeg/无头浏览器走 Docker）
sudo bash install/vps-bootstrap.sh \
  --mode isp --proxy-file /root/.claude-defender/upstream.proxy \
  --tz America/New_York --swap-gb 8 --force-swap \
  --enable-ufw --harden-ssh \
  --docker-coexist --aux-mem 16G --aux-cpu 500% \
  --block-proxy-ips 198.51.100.10,198.51.100.11

# 情况 3：用零依赖本地桥接安全运行 SOCKS5H/账密住宅代理（兼容 Claude CLI / 登录 / 查额度，零密码进 env）
node scripts/socks5-http-bridge.mjs --upstream-file ~/.claude-defender/slot-default.proxy --exec -- claude login

# 情况 4：登号前必跑 VPS 防封 + Docker 挂载防泄露 + 多槽位出口实测（退租前加 --retire-check 清盘）
node scripts/vps-exit-audit.mjs --proxies-file ~/.claude-defender/proxies.txt
```

脚本与配套工具会自动帮你堵死 VPS 远端实战最容易踩的 8 个坑：
1. 🔍 实测 VPS 出口 IP 质量与所在时区（无论机房在美西还是美东，自动对齐出口住宅时区，绝不留 `UTC`）。
2. 💾 自动补建 **4–8GB Swap** 与调大 `nofile=65535`，防止 10+ 并发构建/无头浏览器触发 OOM 导致 SSH 失联。
3. 🚫 写入 `sysctl` 全局禁用 IPv6（`all/default/lo`），杜绝远端双栈漂移。
4. 🌉 内置 `socks5-http-bridge.mjs` 桥接器：把 `socks5h://` / `http://` 账密代理转为 `127.0.0.1:<端口>` 本地 HTTP 代理，彻底治好 Claude CLI 报 `UnsupportedProtocol`、零 DNS 泄露、断代理直接 502（Fail-Closed）。
5. 🐳 支持 **Docker 辅助共存（方案 C）**：配置 `aux.slice` 资源总闸 + `daemon.json` 写死 `"ipv6": false` + 独立 `nftables` 表（无 `flush ruleset` 冲突，`forward` 链从内核层阻断容器访问静态住宅 IP）+ 自动扫运行中容器挂载防 `.claude`/`.codex` 泄露。
6. 🔒 安全 SSH 加固（核验公钥非空 + `sshd -t` 后才禁密码登录）与 UFW 入站拦截（先放行 SSH 端口，绝不断连）。
7. 🧹 内置 `vps-exit-audit.mjs`：检测 `settings.json` 残留代理覆盖与损坏 JSON、跨槽位重复出口与退租前凭据清盘（`--retire-check`）。
8. 🔑 输出可直接粘贴到本机 `~/.ssh/config` 的专属密钥 + 心跳保活配置，配合 **VS Code Remote-SSH + `tmux`** 断网续跑。

📖 完整选型、压测、7 大隐蔽泄露审计与 Docker/nftables 共存实战见 [vps-remote-guide.md](skills/claude-defender/references/vps-remote-guide.md)。

#### 2. 极简彩蛋：只有海外 VPS、不想装 Clash？一键 SSH 隧道模式

```bash
# 在本地一键拉起 SOCKS5 动态隧道并自动绑定到 default 槽位，直接配合 gate / browser / run 使用
node scripts/claude-defender.mjs tunnel --host ubuntu@<你的VPS地址> --port 7898 --slot default --save-manifest
```

📖 完整选型、4 核 8G Windows RDP 方案与 Tailscale 移动端远控见 [vps-remote-guide.md](skills/claude-defender/references/vps-remote-guide.md)。

---

## ✨ 为什么选 Claude Defender

| 常见风控痛点 | 传统做法的隐患 | 🛡️ Claude Defender 的工程解法 |
| :--- | :--- | :--- |
| 🔄 **多账号共用同一代理端口** | 在 7897 全局口轮换登录多个账号，直接关联串号 | **1 账号 = 1 独立本地端口 = 1 静态住宅 ISP**，自动避开保留端口 |
| 💥 **代理挂了静默直连** | 代理断开后 CLI/浏览器直接回落本机网络，瞬间暴露真实 IP | **证据门禁 Fail-Closed (`gate` / `--strict`)**：未拿齐 5 项实测证据直接拦截拒绝启动 |
| 🌏 **中国运营商 / 香港节点 DNS 泄露** | `respect-rules` 缺失或漏配 `chrome.cloudflare-dns.com` | Clash `respect-rules: true` + `DOMAIN-SUFFIX,cloudflare-dns.com` + Chrome Secure DoH + `--host-resolver-rules` |
| 📡 **机场节点抖动导致 `ECONNRESET`** | 单节点超时断连或切节点换了出口 IP | 前置中转自动 `fallback` 故障转移 + `keep-alive: 15s` + 封堵 UDP 443 (QUIC)，**中转切换但外层 ISP 永不变** |
| 🌐 **Chrome 多开代理参数被吞** | 共用用户目录时 `--proxy-server` 被已开进程忽略 | 强制独立 `--user-data-dir` + 禁非代理 WebRTC UDP + 自动按出口国家同步语言与 `TZ` |
| 🧬 **多机克隆 VM / 复制目录串号** | 拷贝 `.claude.json` 撞 `userID`，或克隆 VM 撞 `machine-id`/MAC | `audit` 自动扫重复 `userID`；`vm-reset-identity.sh` 一键重置客机唯一标识；`cleanup` 可逆归档废弃槽位 |
| 🧱 **公网 IPv6 / 子进程绕过代理** | 运营商下发 IPv6 或子进程无视代理变量静默直连 | Clash 尾部 `IP-CIDR6,::/0,REJECT` + `killswitch-plan` 三平台禁 IPv6 与防火墙防直连（均附一键回滚） |

---

## 🧩 核心架构与防护拓扑

```mermaid
flowchart LR
    subgraph Local["本机多账号强隔离 / VM / VPS（Claude Defender）"]
        A1["👤 账号 default<br/>~/.claude + 隔离 Chrome"]
        A2["👤 账号 2<br/>~/.claude-2 + 隔离 Chrome"]
        A3["👤 账号 3<br/>~/.claude-3 + 隔离 Chrome"]
        A4["👤 账号 N<br/>~/.claude-N + 隔离 Chrome"]
    end

    subgraph Gate["🚧 证据门禁 Fail-Closed"]
        G["TCP 可达 · 真实出口 IP<br/>非受限区 · 0 撞 IP · 0 公网 IPv6"]
    end

    subgraph Clash["⚙️ Clash Verge Rev / Mihomo（独立端口 + IPv4-Only + 防泄露规则）"]
        P1["127.0.0.1:7898 → 静态住宅 ISP #1"]
        P2["127.0.0.1:7901 → 静态住宅 ISP #2"]
        P3["127.0.0.1:7902 → 静态住宅 ISP #3"]
        P4["127.0.0.1:7903 → 静态住宅 ISP #N"]
        FB["🔄 AI前置-自动故障转移 (fallback)<br/>机场波动自动切 · 外层 ISP 永不变"]
    end

    A1 & A2 & A3 & A4 --> G
    G -->|全部通过| P1 & P2 & P3 & P4
    G -.->|任一项失败| X["⛔ 直接拦截拒绝启动<br/>绝不回落本机网络"]
    P1 & P2 & P3 & P4 --> FB --> Target["☁️ Anthropic / Claude.ai<br/>干净独立住宅 IP + 同区 CF PoP"]
```

覆盖完整四端链路：**浏览器网页登录 → CLI OAuth 回调（自动豁免 `NO_PROXY=localhost,127.0.0.1,::1`）→ Claude Code / Codex 运行 → 后台额度刷新**。

---

## 🚨 不可逾越的底线

> [!WARNING]
> 技术隔离能防住网络/指纹/DNS 泄露，但救不了账号与支付源头踩雷。请务必远离：
> - ❌ **成品号 / 拼车共享号 / 第三方代充 / 代过 KYC**（黑卡拒付和批量注册指纹是头号封号源）
> - ❌ **多账号共用同一张信用卡**或使用一次性临时接码邮箱
> - ❌ **多账号场景下混用 Claude Desktop 桌面端**（单实例共享出口与环境，极易串号）
> - ❌ **直接复制 `.claude.json` 来新建槽位**（会复制设备 `userID` 造成同机关联）
> - ❌ **在登录浏览器里保留免费 VPN 扩展 / 代理切换插件**

完整订阅渠道对比、新号前 7 天冷启动节奏、封号申诉要点与废弃槽位痕迹清理见 [account-lifecycle-and-recovery.md](skills/claude-defender/references/account-lifecycle-and-recovery.md)。

---

## 🔐 分级授权机制

配合 AI Agent 使用本 Skill 时，所有操作严格遵守三层权限边界，绝不静默改动你的系统网络或浏览器：

| 级别 | 操作范围 | 权限策略 | 代表命令 |
| :---: | :--- | :--- | :--- |
| 🟢 **Tier 0** | 只读体检、规则生成与实测取证（零副作用） | 直接执行，输出客观证据 | `audit --json`、`probe`、`gate`、`killswitch-plan`、`--dry-run` |
| 🟡 **Tier 1** | 可逆本地配置（自动 `.bak-*` 备份或移入 `archive/`） | 说明改动清单后执行 | `clash`、`slots set`、`shell-init --apply`、`harden`、`cleanup --apply`、`browser` |
| 🔴 **Tier 2** | 系统级 / 全局网络 / 正在运行的程序变更 | **必须由你明确确认**后执行 | 修改系统时区、关闭主 Chrome/Edge 加固 DoH、重载 Clash 核心、禁用 IPv6 / 启用防火墙 Kill-Switch |

---

## 🛠️ 全套脚本与 CLI 命令速查

### 一键装配脚本（`install/`）

| 脚本 | 适用模式与平台 | 主要功能 | 预演模式 |
| :--- | :--- | :--- | :---: |
| [install/local-setup.ps1](install/local-setup.ps1) | 🅰️ 路线 A · Windows | 测环境 → 生成 Clash 脚本 → 关遥测 → 装 PowerShell 快捷命令 → 体检 | `-DryRun` |
| [install/local-setup.sh](install/local-setup.sh) | 🅰️ 路线 A · macOS / Linux | 测环境 → 生成 Clash 脚本 → 关遥测 → 装 Bash/Zsh 快捷命令 → 体检 | `--dry-run` |
| [install/docker/](install/docker/docker-compose.yml) | 🅱️ 路线 B1 · Docker 隔离舱 | 随机主机名 + 独立卷 + 禁 IPv6 + Fail-Closed 入口门禁，一机多开（含 `.ps1`/`.sh` 启动器） | `--dry-run` |
| [install/vm-bootstrap.sh](install/vm-bootstrap.sh) | 🅱️ 路线 B2 · Linux 客机 | 装 Node/tmux → 对齐时区 → 禁 IPv6 → 可选 UFW Kill-Switch → 绑槽位 → 门禁验收 | `--dry-run` |
| [install/vm-reset-identity.sh](install/vm-reset-identity.sh) | 🅱️ 路线 B2 · 克隆 VM | 重置 `machine-id` / SSH Host Keys / 主机名 + 归档残留 `.claude*` 防撞指纹 | `--dry-run` |
| [install/vps-bootstrap.sh](install/vps-bootstrap.sh) | 🅲 路线 C · 海外 VPS | 测出口 IP → 自动补 4G Swap 防 OOM → 禁 IPv6 → 对齐时区 → 安全 UFW → 生成 SSH 保活 | `--dry-run` |

### 核心 CLI 子命令（`node scripts/claude-defender.mjs <子命令>`）

| 子命令 | 核心参数 | 作用 |
| :--- | :--- | :--- |
| `wizard` | （交互式无参数） | 新手一键向导：自动体检 + 引导配置 路线 A / 路线 B / 路线 C |
| `audit` | `[--ports ...] [--json] [--html [file]] [--open]` | 本机全项体检 + **生成高颜值暗色单文件 HTML 体检仪表盘** |
| `probe` | `--proxy <url1,url2> [--json]` | 经代理实测真实出口 IP、国家、时区、Cloudflare PoP 与跨端口撞 IP 检测 |
| `gate` | `--proxy <url> [--peers <urls>] [--require-tz-match] [--json]` | 证据门禁闸门：通过返回退出码 `0`，失败/证据不足返回 `1`，撞 IP 返回 `2` |
| `clash` | `--in <file> --out <Script.js> [--start-port 7898] [--save-manifest]` | 生成 Clash Verge Rev / Mihomo 防封全局扩展脚本（含 `IP-CIDR6,::/0,REJECT`）并保存槽位清单 |
| `slots` | `list \| set --slot <名> --proxy <url> [--tz <IANA>] \| remove --slot <名>` | 管理本机 `~/.claude-defender/accounts.json` 账号端口清单 |
| `shell-init` | `[--shell pwsh\|bash\|zsh] [--slots ...] [--apply]` | 幂等写入 `claude1..N` / `claude-auto` / `claude-web` / `claude-audit` / `claude-gate` 快捷命令 |
| `harden` | `[--accounts ...] [--browser] [--dry-run]` | 一键关闭 Claude CLI 遥测（自动备份），可选加固 Chrome/Edge 全部 Profile 的 DoH 与 WebRTC |
| `install-hook` | `[--accounts ...] [--dry-run \| --apply]` | 向 `~/.claude*/settings.json` 安装原生 `SessionStart` 防泄露哨兵 Hook（防手滑裸连/串号） |
| `tunnel` | `--host user@vps [--port 7898] [--slot default] [--save-manifest]` | 无 Clash 极简 SSH 动态 SOCKS5 隧道，直连海外 VPS 并自动绑定槽位 |
| `browser` | `[--slot <名>] [--proxy <url>] [--strict] [--auto-tz] [--url <地址>]` | 启动独立 `--user-data-dir` 隔离 Chrome（自动识别目录 `.claude-slot`） |
| `run` | `[--slot <名>] [--proxy <url>] [--tool claude\|codex] [--strict] [--auto-tz]` | Fail-Closed 启动隔离 Claude Code / Codex（自动识别目录 `.claude-slot`） |
| `cleanup` | `--slot <名> [--dry-run \| --apply] [--allow-default]` | 废弃/被封槽位安全清理（默认只读预演，归档至 `~/.claude-defender/archive/`，100% 可逆） |
| `killswitch-plan` | `[--os win\|mac\|linux] [--proxy-port 7898] [--json]` | 只读生成适配三平台的「禁用公网 IPv6 + 防火墙防直连 Kill-Switch + 一键回滚」命令清单 |

<details>
<summary>👀 点击展开：实测体检输出示例（采用 RFC 5737 文档占位 IP）</summary>

```text
=== 体检结论：PASS（安全分 100/100 | 阻断项 0 | 警告项 0）===

[1] 系统时区 / 语言 / 公网 IPv6
  时区: America/New_York  |  语言: en-US
  公网 IPv6: ✅ 无泄露

[2] Claude 账号目录隔离 & 防遥测
  [default] 登录态=有  userID=723b645e  关遥测=✅  自定义接口=否
  [2]       登录态=有  userID=790d5217  关遥测=✅  自定义接口=否
  [3]       登录态=有  userID=279b57e3  关遥测=✅  自定义接口=否

[3] 浏览器安全 DNS (DoH) & WebRTC
  Chrome: DoH=✅ secure  WebRTC=✅ 全部 5 个配置已加固
  Edge:   DoH=✅ secure  WebRTC=✅ 全部 1 个配置已加固

[4] 独立代理出口 IP & 时区实测
  ✅ [7898] 127.0.0.1:7898 → US · 198.51.100.10 · TZ:America/New_York · CF:IAD (420ms)
  ✅ [7901] 127.0.0.1:7901 → US · 198.51.100.11 · TZ:America/New_York · CF:EWR (385ms)
  ✅ [7902] 127.0.0.1:7902 → US · 203.0.113.20  · TZ:America/New_York · CF:EWR (390ms)
```

</details>

---

## ❓ 常见问题与排障

<details>
<summary><b>1. 登录报 <code>Couldn't verify your browser</code> 或人机验证无限转圈？</b></summary>

- 确认使用 `claude-web <槽位>`（即 `browser --slot <名> --strict`）打开独立目录的 Chrome，而非复用已有浏览器进程。
- 确认 `challenges.cloudflare.com`、`fpjs.io`、`cloudflare-dns.com` 与 `claude.ai` 同走一个静态出口。
- 如使用 Edge，请关闭「增强 Web 安全性」并卸载免费 VPN / 代理切换类扩展。

</details>

<details>
<summary><b>2. DNS 泄露检测出现中国运营商（China Mobile/Telecom）或香港 Cloudflare（HKG）？</b></summary>

- 根因通常是 Clash 缺少 `respect-rules: true`，或规则只写了精确 `DOMAIN,cloudflare-dns.com` 而漏掉了 `chrome.cloudflare-dns.com`。
- 使用 `clash` 子命令重新生成 `Script.js`，并访问 `https://chrome.cloudflare-dns.com/cdn-cgi/trace` 验证 `loc` 与 `colo` 均落在出口 IP 所在区域。

</details>

<details>
<summary><b>3. 为什么运行 <code>harden --browser</code> 时提示跳过 Chrome / Edge？</b></summary>

- 浏览器运行时会持续把内存中的 `Local State` / `Preferences` 写回磁盘，直接修改会被覆盖。请彻底退出浏览器（含托盘后台进程）后再执行。

</details>

<details>
<summary><b>4. 某个账号不小心被封了，怎么清理才不连坐其他健康账号？</b></summary>

- 运行 `node scripts/claude-defender.mjs cleanup --slot <被封槽位> --dry-run` 预演，确认后加 `--apply` 安全归档该槽位（不影响其他槽位）。
- 同步清理系统凭据管理器（Windows 凭据管理器 / macOS Keychain）中对应条目并更换全新静态 ISP；若同机连续 2 次以上无故封号，建议直接升级到 **模式 B（VM）** 或 **模式 C（海外 VPS）**。

</details>

更多排障细节与全套深度指南见 `skills/claude-defender/references/` 目录。

---

## 📂 仓库结构

```text
claude-defender/
├── assets/
│   ├── banner.jpg                            # 16:9 中文高传播主封面壁纸
│   ├── banner-en.jpg                         # 16:9 英文暗色极简封面（README.en.md 使用）
│   └── mascot.jpg                            # 1:1 守护者动漫拟人吉祥物
├── docs/
│   └── index.html                            # GitHub Pages 在线体验台（纯前端零上传）
├── examples/
│   ├── proxies.example.txt                   # 静态住宅 ISP 代理示例模板
│   └── .claude-slot.example                  # 项目级自动选号配置示例
├── install/                                  # 三大模式小白一键装配脚本
│   ├── local-setup.ps1                       # 路线 A · Windows 一键装配
│   ├── local-setup.sh                        # 路线 A · macOS / Linux 一键装配
│   ├── docker/                               # 路线 B1 · Docker 轻量一机多开隔离舱
│   │   ├── Dockerfile
│   │   ├── entrypoint.sh
│   │   ├── docker-compose.yml
│   │   ├── docker-launch.ps1
│   │   └── docker-launch.sh
│   ├── vm-bootstrap.sh                       # 路线 B2 · 轻量化 Linux 虚拟机一键初始化
│   ├── vm-reset-identity.sh                  # 路线 B2 · 克隆 VM 防撞指纹一键重置
│   └── vps-bootstrap.sh                      # 路线 C · 海外独立 VPS 一键装配
├── scripts/
│   ├── claude-defender.mjs                   # 跨平台核心 CLI（零依赖，Node 18+）
│   ├── whitelist-ipv4-guard.mjs              # 远端双栈 SSH 客户端侧 IPv4-Only DoH 守卫
│   ├── sync-tier-whitelist.mjs               # 按套餐自动独占白名单出口同步器
│   ├── socks5-http-bridge.mjs                # 零依赖 SOCKS5H/HTTP 账密本地回环 Fail-Closed 桥接器
│   ├── vps-exit-audit.mjs                    # VPS 基线 / Docker 共存 / settings.json / 多槽位出口与清盘审计器
│   ├── workspace-sandbox-guard.mjs           # 三端统一工作区目录沙箱 PreToolUse Hook & 策略 CLI
│   └── claude-defender.test.mjs              # 内置 node:test 自动化测试套件
├── skills/
│   └── claude-defender/
│       ├── SKILL.md                          # Agent Skill 主指令（四阶段工作流 + 分级授权）
│       ├── scripts/
│       │   └── claude-defender.mjs           # 与根目录字节一致的 Skill 内置脚本
│       └── references/
│           ├── architecture-routes.md        # 路线 A：本机多槽位架构与终端快捷配置
│           ├── vm-isolation-guide.md         # 路线 B：轻量化虚拟机 / Cage 隔离实战
│           ├── vps-remote-guide.md           # 路线 C：海外独立 VPS 与远端开发机指南
│           ├── firewall-and-ipv4.md          # 全机 IPv4-Only 与三平台防火墙 Kill-Switch
│           ├── ip-selection-and-audit.md     # 出口 IP 选型、真假家宽 4 步鉴真与多源交叉验货
│           ├── account-lifecycle-and-recovery.md # 订阅渠道、冷启动、KYC 辨析与痕迹清理
│           └── redlines-and-checklist.md     # 防封底线、验收矩阵与高频排障手册
├── README.md                                 # 中文主文档
├── README.en.md                              # English Documentation
├── CHANGELOG.md                              # 版本更新日志
└── LICENSE
```

---

## 🧪 运行自动化测试

```bash
node --test scripts/claude-defender.test.mjs
```

---

## 🙏 致谢与参考

本项目在多账号长期实战基础上，吸收并致敬以下优秀社区项目的防护理念：

- **[Claude-Guardian](https://github.com/Claude-Guardian/Claude-Guardian)** — 四维交互式评估、分级授权机制、账号/支付底线与多路线架构决策思想。
- **[Claude-Cage](https://github.com/Lee-xeo/Claude-Cage)** — 证据门禁 Fail-Closed、代理 IP 自动同步时区/语言及全链路隔离理念。
- **[GoldCage](https://github.com/jidouqie/goldcage)** — Docker 轻量隔离舱一机多开与每容器独立身份理念。
- **[claude-swap](https://github.com/realiti4/claude-swap)** & **[cprof](https://github.com/dcotelo/cprof)** — 多账号流畅切换与按项目目录自动绑定槽位思路。
- **[Claude-Shield](https://github.com/CACEB001/Claude-Shield)** / **[CLAUDE-SHIELD](https://github.com/newtv-ai/CLAUDE-SHIELD)** / **[Claude-anti-ban](https://github.com/Fishason/Claude-anti-ban)** / **[Claudeasy](https://github.com/Pluviobyte/claudeasy)** — 会话防泄露哨兵、可视化体检面板、无 Clash SSH 隧道与 24h 风控观察期实践。
- **[Loop（回环）](https://github.com/gouzikit/loop)** — 多账号独立端口绑定与防串号工程实践。
- **[LINUX DO 社区](https://linux.do)** — 真诚开放的技术交流社区，感谢社区与佬友们的思路启发与持续反馈。

---

## ☕ 请作者喝杯咖啡

如果这个项目帮你保住了主力号或省下了排障时间，欢迎赞助支持，你的每一份鼓励都是持续维护与实测迭代的动力 ❤️

<table>
<tr>
<td align="center" width="50%">
<a href="https://afdian.com/a/gouzikit" target="_blank">
<img src="assets/afdian-button.png" width="260" alt="在爱发电支持 GouziKit" />
</a><br />
<b>爱发电（微信 / 支付宝）</b>
</td>
<td align="center" width="50%">
<a href="https://gouziapi.com" target="_blank">
<img src="assets/gouziapi-banner-zh.png" width="320" alt="Gouzi API 原生多协议 AI 网关" />
</a><br />
<b>使用作者中转站 · <a href="https://gouziapi.com">gouziapi.com</a></b>
</td>
</tr>
</table>

---

## ⭐ Star History

如果本项目对你有帮助，欢迎点一个 ⭐ Star，让更多开发者少踩防封坑。

<a href="https://www.repostars.dev/?repos=gouzikit%2Fclaude-defender&theme=ocean">
  <img alt="Star History Chart" src="https://www.repostars.dev/api/embed?repo=gouzikit/claude-defender&theme=ocean" />
</a>

---

## 📄 免责声明与开源协议

- 本项目仅用于提升个人合法订阅账号的网络稳定性、隐私安全与本地多环境隔离体验，请自觉遵守相关服务条款。
- 基于 [MIT License](LICENSE) 开源。欢迎提交 Issue / PR，如果对你有用欢迎点一个 ⭐ Star！

---

## 🐾 狗子工具箱 · 生态联动（GouziKit Suite）

如果你喜欢 **零废话、开箱即用、从真实踩坑长出来的 AI 编程工具**，欢迎搭配使用并 Follow 作者主页 👉 **[@gouzikit](https://github.com/gouzikit)**：

| 项目 | 定位 | 联动方式 |
| :--- | :--- | :--- |
| 🛡️ **[claude-defender](https://github.com/gouzikit/claude-defender)**（本仓） | Claude / Claude Code 多账号防封底座、远端 IPv6 守卫与一键 Skill | 负责「一号一独立 IP + Fail-Closed 门禁 + 零 DNS/IPv6/遥测泄露」 |
| 🔄 **[loop（回环）](https://github.com/gouzikit/loop)** | 多账号 AI 编码协同、额度轮换与跨设备调度控制台 | 直接复用 `claude-defender` 分配的独立本地端口，实现多号自动调度与手机端远程操控 |

> ✨ 后续每周持续在 **[@gouzikit](https://github.com/gouzikit)** 迭代 Claude Code / Codex / Agent 实用工具与 Skills —— 点个 **Follow** 不迷路！
> ⚡ 如果本项目对你有用，欢迎通过 **[爱发电 (afdian.com/a/gouzikit)](https://afdian.com/a/gouzikit)** 支持作者持续维护。
