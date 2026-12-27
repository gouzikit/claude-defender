# 出口 IP 选型、真假家宽 4 步鉴真与多源交叉验货指南

在多账号隔离实战中，**「买到假家宽」**与**「被单个风控网站分数误导」**是最容易花冤枉钱的两大坑。本指南沉淀了社区长期实测的 **IP 分级选型、4 步 RDAP/PTR 鉴真法、多源交叉工具箱与采购避雷清单**，帮助你在付款前和开机后用客观证据判断一条出口 IP 到底能不能稳跑 Claude。

---

## 一、先打破核心误区：为什么「IP 类型 ≠ IP 质量」

不要把“是否真家宽”当成唯一指标，也不要盯着**某一个检测网站的裸分**做决策：

1. **为什么商业静态 ISP 代理在 IPQualityScore (IPQS) 上经常飘红（85%～99%）？**
   - 商业代理商出售的静态 ISP 代理，底层多为机房服务器通过 BGP 广播或向第三方 IP 租赁商（如常见承租主体 `NET3`、`Aviation`、`Ace Data Centers` 等）整段租用的 `/24` 子网。
   - **IPQualityScore (IPQS)** 会按代理商 `/24` 子网整段标记 `is_proxy = true`，哪怕该 IP 在 **AbuseIPDB = 0%**（零滥用）、**Scamalytics = 0～6%**（极低风险）、**IP-API = `proxy: false` & `hosting: false`**，IPQS 仍可能直接给出 85～99 分。
   - **实战结论**：对于成熟老号的日常 Claude Code CLI / 网页使用，**独享不串号 + 无滥用历史 + 三库地理时区一致 + Cloudflare 正常落地**，远比单看 IPQS 一家分数重要；干净独享的优质静态 ISP / 伪家宽，实战表现往往优于已被多人污染的“真家宽”。
2. **什么时候才需要上「真民宅物理家宽 VPS」？**
   - 当你要运行高价值核心主力号（如 Max 20x）、频繁涉及注册/首次绑卡/高敏支付风控，且追求 **全库 0% 绿标（含 IPQS 0%）** 时，才值得跨出商业代理池，直接上独立民宅物理宽带 VPS（或亲友真实家庭宽带）。

### 三档出口形态对比

| 档位 | 常见成本 | 底层形态 | 典型体检表现 | 适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 一线商业独享静态 ISP 代理** | \$3～\$6 / IP / 月 | 代理商向运营商/承租商租用的独享静态段（支持自选一线 ASN） | AbuseIPDB 0% / Scamalytics 低 / IP-API 多数双 false；IPQS 常偏高 | 多账号日常开发主力、性价比最高（务必买后验 `proxy`/`hosting` 与地理时区一致性） |
| **2. 广播双 ISP 住宅 VPS** | \$10～\$25 / 月 | 海外 VPS 广播双 ISP 住宅段（部分带优化回程线路） | 多数库显示 ISP/Residential，需开机实测是否被标 `hosting` 或漂移 | 单号独立环境、兼顾直连与较低成本 |
| **3. 民宅物理拉线真家宽 VPS** | \$30～\$60+ / 月 | 真实美国民宅/公寓拉 AT&T Fiber / Verizon Fios / Spectrum / Astound 宽带入户 | **IPQS 0% + Scamalytics 0% + AbuseIPDB 0% + WHOIS 归属真实宽带客户** | 高价值主力号（Max 20x）、严格注册与支付环境；国内直连通常较慢，建议套优质中转 |

---

## 二、4 步一眼鉴真：商业租赁段 vs 真民宅家宽（RDAP / PTR 实战法）

拿到任意一条待测 IP 后，按以下 4 步逐层核查，1 分钟就能看穿底层真相：

### 第 1 步：核查 ASN 运营商归属
- **优先一线消费者宽带 ASN**：如 `AS7018`（AT&T）、`AS7922` / `AS7015` / `AS33659`（Comcast）、`AS20115`（Charter / Spectrum 家宽，注意区分骨干网 `AS7843`）、`AS22773`（Cox）、`AS5650`（Frontier）、`AS701`（Verizon）、`AS6079`（Astound / RCN）。
- **必须排除**：云厂商/托管机房 ASN（`Hosting` / `Cloud` / `Data Center`），以及常被冒充家宽的 **Tier-1 骨干网 ASN**（例如 `AS2914 NTT America`、`AS10753 Level 3 / Lumen`、`AS3257 GTT`——信誉分虽高，但并无民用家宽业务）。

### 第 2 步：查 RIR（ARIN / RIPE / APNIC）子网直接注册人
- 通过 RDAP / WHOIS 查询该 IP 所在子网的直接分配对象：
  - **真家宽**：子网直接注册在宽带运营商本人或 `Private Customer - <ISP>` 名下；
  - **商业租赁/广播段**：子网被二次划转（Reassigned）给第三方代理上游、数据中心或商业租赁公司名下。

### 第 3 步：看 Netname 与 Remarks 关键词
- **典型商宽/机房/代理特征词（排除）**：`IDC`、`HOSTING`、`DATACENTER`、`COLO`、`CLOUD`、`VPS`、`PROXY`，以及 **`STATIC`**（即便挂在 AT&T 名下，含 `STATIC` 多半为企业专线或商业托管段）。
- **典型真家宽特征词（加分）**：`CPE`、`BROADBAND`、`DYNAMIC`、`POOL`、`DSL`、`FTTH`、`CABLE`。

### 第 4 步：查 PTR 反向解析 + 抽检同 `/24` C 段邻居
- **PTR 模板**：真实居民宽带通常带有运营商批量分配的反向解析域名（例如 AT&T 典型格式 `xx-xx-xx-xx.lightspeed.<city>.sbcglobal.net`）；若 PTR 含 `server`、`vps`、`static`、`biz` 或完全为空，多半不是民宅宽带。
- **`/24` 邻段抽检**：抽查同 `/24` 网段内 5～7 个相邻 IP，确认邻段 PTR 风格一致、未大面积进入垃圾邮件/爬虫黑名单，且多个主流地理库（`ipinfo` / `ip-api` / `ipapi.is`）的**州与时区完全一致**（警惕一个库报美东 `America/New_York`、另一个库报美西 `America/Los_Angeles` 的漂移段）。

---

## 三、多源交叉验货工具箱（不唯单库论）

买前试测或开机验货时，建议用 **3 个以上独立信源** 交叉核对，并配合本仓库 `claude-defender.mjs probe` / `gate` 实测真实代理链路：

| 工具 / 网站 | 定位与核心优势 |
| :--- | :--- |
| **`https://ipx.al/`** | 社区高口碑综合检测：原生/广播、住宅/机房、黑名单、多库地理对比、分流检测，公式透明无广告 |
| **`https://ip.net.coffee/ip/`** | 深度 IPv4/IPv6 画像，自带 `/dns/`、`/webrtc/`、`/claude/` 专项防泄露检测页 |
| **`https://meowvps.com/tools/ip-check/`** | 多源风控聚合（MaxMind、IP2Location、IPinfo、Scamalytics、AbuseIPDB、IPData、DB-IP） |
| **`https://iplark.com/`** | 擅长输出 `/24` C 段邻居画像与使用场景风险分析 |
| **`https://ipfinal.com/`** & **`https://ipcheck.ing/`** | 一站式 ASN、纯净度、WebRTC/DNS 泄露、MTR 路由与浏览器指纹自检 |
| **`https://ipqc.cc/`** & **`https://ipinfo.io/`** | 快速核查 ASN、RIR 归属与双 ISP 属性 |
| **`bash <(curl -Ls https://Check.Place) -I`** | Linux VPS 开机一键全维度 IP 质量与流媒体/AI 解锁验机脚本 |
| **`node scripts/claude-defender.mjs gate`** | 本仓库自带 Fail-Closed 门禁：实测端口出口 IP、Cloudflare PoP、时区对齐、公网 IPv6 与跨槽位 0 碰撞 |

> [!TIP]
> **端到端实测优先于静态查库**：除查库外，务必经目标代理实测 `https://www.cloudflare.com/cdn-cgi/trace`（确认 `loc` 与 `colo` 落在预期同区机房，如美东 `EWR`/`IAD`）以及 `https://api.anthropic.com/v1/messages`（直达返回官方 JSON 而非 Cloudflare 拦截页）。

---

## 四、采购防坑与反模式清单

1. **警惕廉价“独享静态住宅”超卖与强制回收**：
   - 社区反复出现同一“独享” IP 被同时售给多个订单、月内频繁长时间断线、替换后悄然降级为机房段、或因索赔工单被直接退单回收绑定 IP 的案例。
   - **对策**：买后立刻做多源验货 + 同槽位零碰撞检测；不要把核心高价值账号长期死绑在客服失联、频繁换 IP 的廉价商上。
2. **警惕同一代理商内不同 ASN 质量天差地别**：
   - 实测即使在头部大厂勾选一线美国 ASN，不同段背后的承租主体质量差异极大：有的段 `proxy: false` + `hosting: false` + 三库同区同城，而同订单另几条段却可能直接被标 `proxy: true` / `hosting: true` 或出现地理库美东/美西打架。
   - **对策**：优先选择支持**手动指定一线家宽 ASN**、且允许不满意单条 `Remove` 删换的供应商；拿到后先逐条跑并发 TLS 连通性与 `ip-api` / `ipx.al` / `ipapi.is` 横向对比，把不达标或漂移段立刻洗掉重抽。
3. **警惕“真家宽静默换商宽 / 挑 IP 收费 / 只退站内余额”陷阱**：
   - 部分标榜低价民宅真家宽的商家在公寓线路被运营商收紧后，会静默把用户 IP 替换为企业商宽（如 `Enterprises` / `DCH` 标记段），换回真家宽另收选 IP 费，甚至要求先续费才受理换 IP 工单、拒绝原路退款仅退站内余额。
   - **对策**：下单前先查最新社区真实口碑（切勿轻信过时 SEO 测评软文）；**严禁首单冲年付**，坚持月付并优先使用支持合规争议保护的支付方式；认准 ARIN `DIRECT ALLOCATION` 直属运营商且无 `DCH` / 商宽混杂的原生段。
4. **警惕新注册低价商家的“不退款 + 单方改条款”风险**：
   - 对域名注册时间短、全额不退款、且标榜低价“无限流量真家宽”的新商家，切忌赌年付；务必月付验证实际带宽、TOS 稳定性与真家宽属性。
5. **绝不碰“免费公益共享家宽”**：
   - 不少所谓免费公益住宅 IP 本质是 P2P 带宽共享网络（将你的本地宽带反过来作为他人出口节点），既可能引入不可控法律/滥用风险，也会彻底污染自身网络环境。
6. **谨记「真家宽 ≠ 免死金牌」（50/50 原则）**：
   - 实测即便是高价真民宅家宽，如果复用被封过号的支付卡、未彻底清理旧号本机/Keychain 残留、或浏览器与 CLI 串网切 IP，依然会触发风控。**干净出口只占 50%，另外 50% 是支付隔离、本地残留清理、进程级隔离与工作区沙箱。**

---

## 五、自建原生真家宽 VPS 落地接入工程手册（最小权限 SSH + IPv4-Only + 跨时区多槽位）

购买独立原生美国家宽 VPS（如加州 Frontier / AT&T / Spectrum 民宅光纤）后，按以下 5 个经过生产实测的工程要点落地，兼顾**极高安全性、零泄露与丝滑低延迟**：

### 1. 排坑：为什么开机后公网 `22` 端口连不上，机内 `sshd` 却正常运行？
- **常见根因**：美国真实民宅光纤上游路由器常直接拦截入站 `22` 端口（表现为外网 `IP:22` 超时或秒断，但通过面板 `noVNC` 进机检查 `sshd` 正常监听且无防火墙），而高位端口（如 `22443`）则可直接入站。
- **验证方法**：在面板控制台确认 `ss -tlnp` 与 `curl -s4 ifconfig.me` 正常，用临时高位端口验证入站可达后，直接将 `sshd` 迁至高位端口。

### 2. Ubuntu 24.04 改端口与加固的两大必避陷阱
1. **`systemd` `ssh.socket` 激活陷阱**：Ubuntu 24.04 默认由 `ssh.socket` 接管监听，仅改 `/etc/ssh/sshd_config` 的 `Port` 往往不生效且重启/升级后回滚。必须写持久化 drop-in：
   ```ini
   # /etc/systemd/system/ssh.socket.d/override.conf
   [Socket]
   ListenStream=
   ListenStream=0.0.0.0:22443
   ```
2. **OpenSSH `sshd_config.d/*.conf` 遵循「先匹配生效（First Match Wins）」**：许多云镜像自带 `10-root-login.conf`（内含 `PermitRootLogin yes`），如果你把加固配置命名为 `99-*.conf` 会被 `10-` 覆盖失效！必须命名为 **`01-claude-defender.conf`** 抢先生效：
   ```text
   # /etc/ssh/sshd_config.d/01-claude-defender.conf
   Port 22443
   AddressFamily inet
   PermitRootLogin prohibit-password
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   PubkeyAuthentication yes
   AllowUsers root proxyclient
   AllowTcpForwarding yes
   GatewayPorts no
   X11Forwarding no
   ClientAliveInterval 15
   ClientAliveCountMax 4

   # 转发专用账户进一步锁死最小权限：仅允许正向本地出站转发，禁止反向监听、Agent 转发与 Unix Socket 转发
   Match User proxyclient
       AllowTcpForwarding local
       PermitListen none
       AllowAgentForwarding no
       AllowStreamLocalForwarding no
       X11Forwarding no
   ```
   变更前务必先在确认新私钥免密登录成功后再关闭密码登录，并执行 `sshd -t && systemctl daemon-reload && systemctl reload ssh`（避免中断当前 root 管理连接），再用 `sshd -T -C user=proxyclient | grep -E 'forwarding|permitlisten'` 验收转发账户权限确实收紧为 `allowtcpforwarding local` / `permitlisten none` / `allowagentforwarding no` / `allowstreamlocalforwarding no`。

### 3. 零 Shell 权限的专用代理转发账户（最小权限原则）
不要把 `root` 私钥塞进代理客户端！为 Clash Verge Rev / Mihomo `type: "ssh"` 单独创建无 Shell 权限的受限账户（例如 `proxyclient`）：
- 创建系统账户：`useradd -r -m -s /usr/sbin/nologin proxyclient`
- 在 `/home/proxyclient/.ssh/authorized_keys` 行首写死最小权限限制：
  ```text
  restrict,port-forwarding ssh-ed25519 AAAA...your-dedicated-clash-key...
  ```
- 效果：该密钥**仅能建立 `direct-tcpip` TCP 转发通道**，无法执行任何命令、无法分配 PTY、无法开启 X11 或 Agent 转发；客户端同时在 Clash 中配置 `host-key` 钉扎服务器 Ed25519 主机公钥防中间人攻击。

### 4. IPv4-Only + BBR + 极简防火墙（仅暴露 1 个加密端口）
- **彻底禁动态 IPv6 + 开 BBR**：多数真家宽为“静态 IPv4 + 动态 IPv6”，写入 `/etc/sysctl.d/99-claude-defender.conf`：
  ```ini
  net.ipv6.conf.all.disable_ipv6 = 1
  net.ipv6.conf.default.disable_ipv6 = 1
  net.ipv6.conf.lo.disable_ipv6 = 0
  net.core.default_qdisc = fq
  net.ipv4.tcp_congestion_control = bbr
  ```
- **极简防火墙**：`ufw default deny incoming && ufw allow 22443/tcp && ufw --force enable` —— 整台机器公网不裸露任何 HTTP/SOCKS5 明文代理端口，仅暴露 1 个纯密钥认证的加密 SSH 端口。
- **严守家宽 AUP**：真民宅光纤严禁 BT/P2P 下载、大流量公开节点转发或多人共享，仅限本人 Claude / 开发低频合规使用。

### 5. Clash 双分支优先顺序与「美东 + 美西混排」时区对齐
- **中转优先、直连兜底**：真实美国家宽未做跨境回程优化，国内直连易丢包超时；在 Clash `fallback` 组中将 **`Relay`（经 `AI前置-自动故障转移` 中转 → 家宽 SSH）排在第一位、`Direct` 放第二位**，兼得原生真家宽落地与低丢包高速体验。
- **美东 + 美西混合多槽位时区策略**：当你同时持有 4 个美东住宅槽位（`America/New_York`）和 1 个加州美西真家宽主力槽位（`America/Los_Angeles`）时，**切勿反复切换宿主机全局系统时区**——宿主机保持对齐主力多数槽位，给跨时区槽位通过 `claude-defender.mjs browser/run --slot <N> --strict --auto-tz` 注入进程级独立时区即可实现 5 个槽位各自精准对齐。

