# 防封底线清单、风险核查表与高频故障排障

---

## 一、不可逾越的账号与支付红线（技术配置救不了的雷）

网络隔离再完美，一旦触碰以下红线仍会秒封或连坐：

1. **绝不购买成品号 / 共享拼车号 / 第三方代充**：黑卡拒付（Chargeback）与批量注册指纹是最常见的直接死因。
2. **绝不共用支付方式**：每个 Claude 账号应使用独立的支付渠道/虚拟卡或官方 App Store / Google Play 内购通道，不要用同一张卡反复给多个账号订阅。
3. **绝不使用一次性临时邮箱或廉价批量域名邮箱**：优先使用独立、有正常历史沉淀的主流邮箱（Gmail / Proton / Outlook / iCloud）。
4. **绝不混用 Claude Desktop 桌面端与多账号 CLI**：Claude Desktop 是单实例 Electron 应用，不方便按账号绑定独立端口与隔离配置目录；多账号用户请严格只用「隔离 Chrome + 隔离终端 CLI」。
5. **绝不直接拷贝 `.claude.json` 来新建账号槽位**：`.claude.json` 内含设备关联的 `userID`，直接复制会让两个账号共享同一 `userID` 造成关联。每个新槽位必须空目录起步，通过专属独立 IP 全新完成 OAuth 登录。
6. **绝不在登录浏览器中保留免费 VPN 扩展或代理切换插件**：免费扩展不仅污染 WebRTC/DNS，还会劫持请求头或突然切回脏 IP。
7. **避免高频无规律异地跳变**：固定静态住宅 ISP 后尽量长期稳定使用，不要在 US East / JP / SG / UK 之间一天来回切换。

---

## 二、全链路安全自检矩阵（验收清单）

| 防护层 | 检查项 | 合格标准 | 常见反面案例 |
| :--- | :--- | :--- | :--- |
| **出口 IP 层** | 静态住宅 ISP 质量 | 原生住宅/ISP ASN，低欺诈分，非机房段，非受限国家 | 机场万人骑节点、低价机房 IP、HK/SG 中转直出 |
| **账号隔离层** | 出口 IP 绑定 | 1 账号 = 1 独立本地端口 = 1 独立 ISP，跨槽位 0 碰撞 | 多个账号共用 7897 全局端口轮换 |
| **失败兜底层** | Fail-Closed 门禁 | 代理不通 / IP 碰撞 / 证据不完整时直接拦截拒绝启动 | 代理挂了自动回落直连，瞬间暴露真实 IP |
| **DNS 防泄露** | Clash + 浏览器 DoH | Clash `respect-rules: true` + 海外 DoH；Chrome `mode: secure` + `cloudflare-dns.com` 走静态出口 | DNS 走本机电信/移动 `223.5.5.5`，或落到 `HKG` 香港节点 |
| **UDP / QUIC** | 禁 QUIC + WebRTC | Clash 规则 `REJECT` UDP 443；Chrome `disable_non_proxied_udp` | 浏览器 QUIC 绕过代理或 WebRTC 暴露局域网/公网真实 IP |
| **IPv6 策略** | IPv4-Only | 宿主机无公网 IPv6 泄露，Clash `ipv6: false` | 运营商下发公网 IPv6 直接绕过 IPv4 代理 |
| **环境指纹层** | 时区与语言一致 | 宿主机/进程时区与出口 IP 所在时区匹配，Chrome `accept_languages` 匹配地区 | 出口美东 IP，系统却是 `Asia/Shanghai` + 纯中文头 |
| **遥测隐私层** | Claude CLI 遥测 | 全部 `~/.claude*` 写入 `DISABLE_TELEMETRY=1`、`DISABLE_ERROR_REPORTING=1`、`DISABLE_BUG_COMMAND=1` | 默认开启遥测持续上报宿主环境指纹 |
| **OAuth 回调** | `NO_PROXY` 豁免 | `NO_PROXY=localhost,127.0.0.1,::1` | `/login` 本地回调被代理拦截导致登录卡死 |

---

## 三、高频实战故障排障

### 1. 网页登录报 `Couldn't verify your browser` 或 Cloudflare Turnstile 无限转圈
- **常见根因**：
  1. Edge 增强 Web 安全性（Super Duper Secure Mode）或第三方扩展拦截了人机校验脚本。
  2. 浏览器 `challenges.cloudflare.com`、`fpjs.io`、`cloudflare-dns.com` 没和 `claude.ai` 走同一个静态出口，导致风控看到「主站 IP ≠ 校验 IP」。
  3. 开了 Chrome 却没指定独立 `--user-data-dir`，导致参数被已运行的 Chrome 吞掉，`--proxy-server` 根本没生效！
- **解法**：使用 `node scripts/claude-defender.mjs browser --slot <名> --strict --auto-tz` 启动全新独立 `--user-data-dir` 的 Chrome 窗口，并确保 Clash 规则包含完整 Cloudflare/Fingerprint 域名走 `AI-ISP-EXIT`。

### 2. DNS 泄露检测出现中国运营商（China Mobile / Telecom）或香港 Cloudflare（HKG）
- **根因**：
  - Clash 未设置 `respect-rules: true`，导致海外域名 DNS 请求走了机场默认出口或国内 DNS。
  - 规则只写了精确 `DOMAIN,cloudflare-dns.com`，漏掉了 Chrome 安全 DoH 实际请求的 `chrome.cloudflare-dns.com`！
- **解法**：使用本脚本生成的 `Script.js`，同时确保：
  - Clash DNS 配置 `respect-rules: true` + `nameserver: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]`。
  - 规则使用 `DOMAIN-SUFFIX,cloudflare-dns.com,AI-ISP-EXIT`（覆盖 `chrome.cloudflare-dns.com`）。
  - 浏览器安全 DoH 模板设为 `https://chrome.cloudflare-dns.com/dns-query`。
  - 验证方式：访问 `https://chrome.cloudflare-dns.com/cdn-cgi/trace`，确认 `loc=US`（或你的出口国家）且 `colo` 为出口当地机房。

### 3. Claude Code 频繁 `ECONNRESET` / `API Error` / 流式断连
- **根因**：
  - 机场前置单节点丢包抖动，且未配置 `fallback` 自动故障转移。
  - Clash 默认长连接保活时间过长，NAT 超时后半开连接被静默切断。
  - HTTP/3 (QUIC) 在链式代理上丢包触发重置。
- **解法**：本脚本生成的 `Script.js` 已内置 `keep-alive-idle: 15`、`keep-alive-interval: 15`、`tcp-concurrent: true`、`UDP 443 REJECT` 与 `AI前置-自动故障转移` 组。

### 4. Chrome 多开代理不生效（明明传了 `--proxy-server` 却还是走默认 IP）
- **根因**：Chromium 只要检测到同一个 `--user-data-dir` 已有进程存活，就会把新命令转发给旧进程打开新标签页，直接忽略命令行上的 `--proxy-server`！
- **解法**：每个账号必须使用**完全独立的 `--user-data-dir`**（`claude-defender.mjs browser --slot <name>` 已自动隔离到 `~/.claude-defender/profiles/claude-<slot>`）。

### 5. `harden --browser` 提示跳过 Chrome / Edge
- **根因**：浏览器在退出前会持续把内存中的 `Local State` 和 `Preferences` 写回磁盘，运行中修改会被覆盖甚至损坏。
- **解法**：彻底关闭所有浏览器窗口及托盘后台进程后再执行 `node scripts/claude-defender.mjs harden --browser`。

### 6. 本机已禁用 IPv6，但双跳 SSH 专线出口仍变成远端 IPv6（如 `2a01:7e03::`）
- **根因**：双栈远端 SSH 节点收到域名后会优先解析 AAAA 走 IPv6；且 Mihomo `sniffer.override-destination: true` 会把纯 IPv4 隧道重新改写回域名。
- **解法**：Clash `sniffer` 改 `override-destination: false`（保留规则匹配不篡改目的地）+ 内部监听 `:17904` + 本地运行 `scripts/whitelist-ipv4-guard.mjs` 监听 `:7904`（严格经 `:17904` 走海外 DoH 只查 A 记录并拦截裸 IPv6）。详见 [hybrid-whitelist-and-speed.md](hybrid-whitelist-and-speed.md)。

### 7. 把多条静态住宅 ISP 串在一条白名单 IP 前面做“叠加净化”
- **根因（经典反模式）**：服务器只认最终落地 IP，4 个住宅串进 1 个白名单出口等于所有账号退回“多号共一 IP”，且延迟暴增。
- **解法**：白名单专线与多条静态住宅 ISP 必须**并联独立落地**，用 `scripts/sync-tier-whitelist.mjs` 把白名单端口 `:7904` 分配给最高套餐主力号（如 Max 20x），其余 Pro 号各占独立住宅端口。

### 8. 静态住宅 ISP 切到 `AI前置-最低延迟` 后反而变慢或偶发断流
- **根因**：`url-test` 仅测到近端 Cloudflare（港/新/日）的延迟，容易挑到去美东/美西住宅跨洋绕路的节点，且定时切换会打断链式长连接。
- **解法**：`AI前置中转` 务必锁定 **`AI前置-自动故障转移`（`fallback`）**，把 `url-test` 仅留给 `高速冲浪` 分流组。

### 9. 自建美国真家宽 VPS 的 `22` 端口外网不通，但机内 `sshd` 正常监听且无防火墙
- **根因**：真实民宅宽带上游路由器常直接拦截入站 `22` 端口；且 Ubuntu 24.04 使用 `systemd` `ssh.socket` 激活，仅修改 `sshd_config` 的 `Port` 往往不生效。
- **解法**：通过面板 noVNC 写入 `/etc/systemd/system/ssh.socket.d/override.conf` 迁至高位 IPv4 端口（如 `22443`），用 **`01-claude-defender.conf`**（利用 First-Match-Wins 压过镜像默认 `10-*` 配置）开启纯密钥认证 + 零 Shell 权限转发用户（`restrict,port-forwarding` + `/usr/sbin/nologin`），详见 [ip-selection-and-audit.md](ip-selection-and-audit.md)。

### 10. 隔离浏览器登录报 OAuth 不一致（`State mismatch`）、Google 提示“此浏览器可能不安全”、Cloudflare 407 或回调失败
- **根因**：
  1. **Google OAuth 拦截调试通道**：浏览器一旦带 `--remote-debugging-pipe` 等远程调试通道，`accounts.google.com` 会将其判为自动化控制并拒绝登录；
  2. **OOPIF / Worker 407 卡死**：在使用 CDP 鉴权的系统上，Cloudflare Turnstile 与 OAuth 弹窗运行在独立进程 iframe（OOPIF）或 Worker 中，只监听顶层 `page` 会漏掉子目标的 `Fetch.authRequired`；
  3. **IPv6 `::1` 与回调收尾**：`--host-resolver-rules` 漏掉 `EXCLUDE ::1` 时 Windows `localhost` 走 IPv6 回环会阻断回调；且官方 CLI 报登录后若立刻强杀进程，浏览器会停在「localhost 拒绝连接」（应延迟 2–3 秒再结束）；
  4. **后台残留与并发串号**：Chrome `background_mode` 或 Edge `Startup Boost` 关窗后常驻锁住 `lockfile`，以及连点两次登录触发两套 `state` 互相覆盖。
- **解法**：
  - 使用 `claude-defender.mjs browser --slot <name> --strict`（v1.5.4+）：Windows 上默认**不挂 `--remote-debugging-pipe`**，带账密 / `socks5h://` 代理自动走 **`netstat` + `Win32_Process` 进程树按连接放行**（非本浏览器进程一律 `403 Forbidden`，浏览器本身 100% 为普通 Chrome/Edge、`navigator.webdriver === false`，完美通过 Google / Claude / Codex / 反重力登录）；
  - 仅在非 Google 站点需要单窗口覆盖 Windows 时区时，才显式传 `--cdp-tz`；
  - 已内置 `EXCLUDE ::1`、`--disable-background-mode`、`--disable-features=msEdgeStartupBoost`、`--disable-sync`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp` 与 `Local State` 禁用后台常驻/启动增强；
  - 若在桌面端自动化打开 OAuth 授权页（RFC 9700），优先经一次性本地短链（`http://127.0.0.1:<port>/go/<nonce>` 首次 `302`、重复 `410`）跳转，避免 `state`/`code_challenge` 落入进程 `argv`，回调完成后抹除 URL 查询参数。

### 11. 国内直连住宅代理不通：为什么「借道日常 Clash :7897」危险，而「单一 AI 专用前置端口」更干净？
- **根因**：
  1. 日常 `:7897` / TUN 常挂香港/新加坡或自动测速节点，随时切换就会打断 AI 长连接并诱发用户切回平时浏览器重试；
  2. 将每条住宅代理账密写进 Clash `Script.js` 维护成本高且动了日常 DNS/分流规则。
- **最优解法（二选一）**：
  - **推荐主力**：使用海外独立 VPS 执行机直连住宅出口（零 Clash、零机场中转）；
  - **纯本机最简架构**：只在 Clash `Script.js` 末尾非侵入追加 **1 个独立 AI 专用前置端口**（如 `17897`，`udp: false`，排除港/中节点，不动日常规则，修改前走「SHA-256 校验 → `COPYFILE_EXCL` 备份 → 空 VM 沙箱前后字段比对 → 原子替换」），住宅代理账密绝不写入 Clash，改由本地 `socks5-http-bridge.mjs --front-port 17897 --upstream-file <0600-file>` 做两跳嵌套拨号（严禁使用 `7890–7904` 或 `17904`）。
  - **协议诚实告知**：普通 `http://`/`socks5://` 代理在第一跳中转时握手本身不加密；追求端到端防中转嗅探请选用 `https://` 住宅代理、海外 VPS 或原生真家宽 SSH 专线。

### 12. 启用代理/规则后国内网站全部打不开（但 `GEOSITE,cn,DIRECT` 分流规则是对的）
- **根因（国内 DNS 死锁）**：
  1. `dns.direct-nameserver`、`proxy-server-nameserver` 或 `nameserver-policy["geosite:cn,private"]` 被指到了未运行的本地代理/桥接端口（例如 `127.0.0.1:17892`）或非 `DIRECT` 代理（如 `#US1`），或者在 `respect-rules: true` 下国内 DoH 没加 `#DIRECT` 被规则误送进代理；
  2. 旧配置残留了 `direct-nameserver-follow-policy: true` 或指向海外代理的 `fallback`；
  3. 此前对**日常主浏览器（Chrome/Edge）**全局强制锁死了海外 DoH（`chrome.cloudflare-dns.com`），导致访问国内网站也要先走海外住宅代理查 DNS——代理/桥接一停全网断连，通着也会绕美解析慢 CDN。
- **最优解法（防封零降级 + 国内零影响）**：
  - **国内外 DNS 硬隔离**：国内直连与 `geosite:cn,private` 统一使用纯 IP 国内 DoH 并显式加 `#DIRECT`（`https://223.5.5.5/dns-query#DIRECT`、`https://1.12.12.12/dns-query#DIRECT`），设置 `direct-nameserver-follow-policy: false` 并清理旧 `fallback`；海外域名继续走 `1.1.1.1 / 8.8.8.8` DoH + `respect-rules: true`（零中国/香港 DNS 泄露）。
  - **浏览器 DoH 分层**：日常主浏览器保持系统自动 DNS（交由 Clash 做国内外分流），仅加固 WebRTC；如之前锁过主浏览器海外 DoH，关闭浏览器后运行 `node scripts/claude-defender.mjs harden --browser --restore-main-doh` 一键恢复。只有 Claude 专属隔离浏览器（`browser --slot`）才单独锁定海外 DoH。

### 13. `api.ipify.org` 能通，但访问 `chatgpt.com` / `claude.ai` / `api.anthropic.com` 超时（切勿用 `fake-ip-filter` 硬绕）
- **根因（两大高频诱因）**：
  1. **机场前置默认落到了香港节点**：国内机场订阅通常把香港节点排在最前面，若 `AI前置-自动故障转移` 未按地区排序，会优先锁死在 `香港` 节点上，而大量机场的香港节点会屏蔽或超时 AI 域名；
  2. **明文 `http://` 住宅代理裸连跨境**：未挂接加密机场前置（`dialer-proxy` 缺失或误选 `DIRECT`）时，国内直接发送明文 `CONNECT chatgpt.com:443` 易被跨境阻断超时，而按纯 IP 连接看似能通，容易误导排查去魔改 `fake-ip-filter`。
- **解法**：
  - 使用 `claude-defender`（`v1.6.1+`）生成的 `Script.js`：`AI前置-自动故障转移` 会严格按 **美国 → 日本 → 新加坡/台湾 → 其他海外** 排序并默认排除香港/澳门/中国节点（仅 `高速冲浪` 保留香港）；
  - 确认住宅代理挂接了加密海外前置（绝非 `DIRECT`）；若无机场仅直连，改用 `type: socks5`（`udp: false`、`ip-version: ipv4`）而非明文 `http`；
  - **切勿**把 AI 域名塞进 `fake-ip-filter` 当作解法（对走 `HTTP_PROXY` 的 CLI / 隔离浏览器无效，且明文代理依然会被 SNI 掐断）。

### 14. 一启动 Clash（TUN 模式）全机或 AI 工具（如 DeepSeek Harness / DSH）就断网，但走 `7897 / 7898` 代理端口却正常
- **根因（三大常见诱因）**：
  1. **`fake-ip-range` 与云桌面/VPN `tun.route-exclude-address` 网段重叠（最隐蔽！）**：常见云桌面/企业 VPN 会在 `tun.route-exclude-address` 中排除 `198.18.0.0/20`，若订阅默认 `fake-ip-range: 198.18.0.1/16`，系统分到的 Fake-IP 落在 `198.18.0.x` 会绕过 TUN，导致「走 7897/7898 端口正常、不走显式代理的系统级直连全挂」；
  2. **全局 `UDP 443 (QUIC) REJECT` 误伤国内 QUIC 应用**：若把 `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` 放在所有国内规则之前，依赖 QUIC 的国内桌面工具（例如 DeepSeek Harness 连接 `harness.deepseek.com`）会被切断；
  3. **Windows 防火墙残留失效旧 TUN 网卡 GUID**：旧版 Kill-Switch / Public 阻断规则豁免的是失效旧 TUN 网卡 GUID，新版 Clash 新建 TUN 网卡（如 `Mihomo` / `US1Tun`）后被防火墙拦死。
- **解法**：
  - 使用新版 `claude-defender` 生成的 `Script.js`：已内置 **CIDR 重叠自动避让**（检测到 `tun.route-exclude-address` 与 `fake-ip-range` 重叠时自动迁至 `198.18.128.1/18` / `198.19.0.1/16`）以及 **国内/DeepSeek QUIC 优先放行**（在 `UDP 443 REJECT` 前放行 `deepseek.com`、`GEOSITE,cn`、`GEOIP,CN` 的 UDP 443）；
  - 若涉及 Windows 防火墙阻断：先备份防火墙状态（`netsh advfirewall export`），再按 `Get-NetAdapter` 查出的当前真实 TUN 网卡别名补入豁免（或在 Clash 中固定 `tun.device` 名称），日常主力 Windows 优先采用「应用级防火墙拦截」，详见 [firewall-and-ipv4.md](firewall-and-ipv4.md)。

