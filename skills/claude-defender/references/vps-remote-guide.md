# 路线 C：海外独立 VPS 与远端执行机防封实战指南（生产级完整版）

**路线 C** 的核心理念是 **「算力云端化 + 出口住宅化 + 边界硬隔离」**：将多单并发构建、Agent 自动化流水线与 24/7 后台任务放到海外 Linux VPS，同时通过 **按账号绑定的静态住宅代理（Fail-Closed）**、**本地 HTTP 桥接** 与 **Docker 辅助隔离**，做到「即便跑在便宜高配的机房 VPS 上，Claude / Codex 看到依然是 100% 纯净的独立住宅 IP」。

---

## 一、VPS 选型、压测与架构决策

### 1. 三种出口架构对比

| 架构类型 | 适用前提 | 优势 | 核心注意事项 |
| :--- | :--- | :--- | :--- |
| **架构 C1：原生静态住宅 / 双 ISP VPS** | 直接租用美/日/欧原生住宅或双 ISP 线路 VPS | 整机出口即干净住宅 IP，配置最简 | 单机通常只有 1 个 IP，适合单号；买后仍须实测 ASN 与 Cloudflare PoP |
| **架构 C2：高配机房 VPS + 多条外挂静态住宅 ISP（多号推荐）** | 租用高性价比大内存 KVM VPS（如 8 核 32G NVMe），按账号槽位绑定多条独立静态住宅代理（`http://` / `socks5h://`） | **成本极低、内存充足、一台机器可并发跑多个互不串号的 Claude / Codex 账号** | **严禁在配好并验通 Fail-Closed 住宅代理前登录账号**；绝不能回落机房 IP 直连 |
| **架构 C3：双机隔离（\$1–3/月廉价控制面 + 高配执行机）** | 需要本地电脑彻底关机后依然 24 小时手机/机器人派单，且希望控制面与重活执行机物理隔离 | 执行机跑 FFmpeg/浏览器 OOM 或换机房时，控制面与历史台账纹丝不动 | **绝不要把个人开发控制面混装到对外商业生产/收费服务器**；两台机器选同城（延迟 1–2ms） |

### 2. 硬件与机房选型实战经验

1. **内存比显卡重要得多**：
   - AI 编程 Agent（Claude Code / Codex）是 I/O 密集型，**不需要买贵价 GPU VPS**；
   - 如果计划 10 单并发或配合无头浏览器（Playwright/Chromium），峰值内存极易到 15–24GB，**32GB RAM 是稳妥甜点位**，并建议配 **4–8GB Swap** + `ulimit -n 65535` 防止突发 OOM 导致 SSH 假死。
2. **独享核 vs 共享核 & 零超售实测**：
   - 长期满载跑 FFmpeg / 大型编译若用纯共享核易触发限频或 AUP；优先选明确包含 **独享核心（Dedicated vCPU）** 的套餐（例如 3 独享 + 5 共享），并将重度转码限制在独享核额度内（`--cpus=3`）。
   - **开机必做 90 秒满载压测**：观察 `top` / `mpstat` 中的 **`%steal`（CPU 偷取率）**——健康无超售宿主机应接近 **`0%`**。
3. **机房地域与住宅 IP 跨洲延迟真相**：
   - 住宅代理如采用 **账号+密码认证**（非家庭 IP 白名单），海外 VPS 可**直接连接静态住宅代理**，无需绕回本地电脑；
   - 美东机房（纽约/芝加哥）到美东静态住宅仅 **6–25ms**；即便美东缺货改选**美西（洛杉矶）**，走美国东西岸骨干直连美东住宅也仅 **63–66ms**（对比国内经中转 180–260ms 仍快 3–4 倍，AI 编程体感零差异，反而国内 SSH 直连和调用国内模型 API 更顺）。
   - **铁律**：无论机房在美西还是欧洲，**系统时区必须对齐你的住宅出口 IP 所在时区**（如 `America/New_York`），绝不能停留在默认的 `Etc/UTC`！

---

## 二、核心防封铁律：跨机「一号一 IP」与零泄露

### 1. 铁律：「账号认 IP，不认机器」
如果同一个 Claude 账号既在本机电脑用、又在远程 VPS 上用：
- **必须绑定完全相同的那一条静态住宅 IP**（例如本机 `default` 走 RCN `IP_A`，VPS 上 `default` 也必须走 `IP_A`）；
- **严禁不同账号共用同一条住宅 IP**（包括 Claude 与 Codex 之间也建议彻底分开，避免同 IP 串行为特征）；
- **严禁同一账号在本地与 VPS 上同时高并发双开**（控制面应加全局槽位互斥锁，或人工错开时段）；
- **主力白名单双跳 SSH 专线账号（如 Max 20x）建议留在本机独占**：不把双跳私钥搬到 VPS，VPS 节点开启 `requireSlotProxy`（未配置专属代理的槽位直接拒绝启动），防止误派主力号到 VPS。

### 2. 解决真实大坑：`socks5://` 导致 Claude CLI 报 `UnsupportedProtocol`

许多高纯净静态住宅 ISP（如 RCN）只提供 **SOCKS5 账密代理**，但实战中直接把 `HTTPS_PROXY=socks5://user:pass@ip:port` 传给 Claude Code CLI 会遇到两大硬伤：
1. **协议不兼容**：Node.js / `undici` 客户端直接解析 `socks5://` 会报 `UnsupportedProtocol` 失败；
2. **凭据泄露**：把明文 `user:pass` 写进环境变量会暴露给所有子进程、崩溃日志与进程列表。

**标准解法：使用仓库内置的零依赖桥接器 [socks5-http-bridge.mjs](../scripts/socks5-http-bridge.mjs)**：
- 仅监听 `127.0.0.1:<临时端口>`，对外提供标准 HTTP `CONNECT`（100% 兼容 Claude Code CLI、Codex、curl、Node.js、Python）；
- 上游同时支持 **`http://`（`CONNECT` + `Proxy-Authorization`）** 与 **`socks5://` / `socks5h://`（RFC 1928 + RFC 1929 账密 + `ATYP=0x03` 远端域名解析，零 VPS DNS 泄露）**；
- 内置 **IPv6 阻断、内网/云元数据/非规范 IP 拦截、发信端口（25/465/587）阻断、严格 Fail-Closed（上游断开直接返回 502，绝不回落机房直连）**；
- 自动剥离原始代理账密，并强制注入 Claude 三大防遥测变量（`DISABLE_TELEMETRY=1`、`DISABLE_ERROR_REPORTING=1`、`DISABLE_BUG_COMMAND=1`）。

```bash
# 1. 将某槽位上游代理写入 0600 私有文件（严禁提交 Git）
mkdir -p ~/.claude-defender && chmod 700 ~/.claude-defender
printf 'socks5h://user:pass@198.51.100.10:17301\n' > ~/.claude-defender/slot-default.proxy
chmod 600 ~/.claude-defender/slot-default.proxy

# 2. 用临时桥接模式执行登录、查额度或跑任务（退出自动销毁回环端口，零密码残留）
node scripts/socks5-http-bridge.mjs \
  --upstream-file ~/.claude-defender/slot-default.proxy \
  --exec -- claude login

# 3. 或作为某槽位常驻回环 HTTP 代理启动
node scripts/socks5-http-bridge.mjs \
  --upstream-file ~/.claude-defender/slot-default.proxy \
  --port 18081
```

---

## 三、深度审计总结：最容易漏网的 7 个隐蔽泄露点

实战中，真正导致 VPS 暴露机房 IP 或串号的往往**不是“干活的那条命令”**，而是以下 7 个边缘路径（务必全部堵死）：

| # | 隐蔽泄露点 | 后果 | 正确解法 |
| :---: | :--- | :--- | :--- |
| **1** | **网页 / 设备码 OAuth 登录没走代理** | 干活走了住宅 IP，但 `claude login` 裸连了机房 IP | VPS 侧用 `socks5-http-bridge.mjs --exec -- claude login`；**同时本机浏览器用该号独立 Chrome + 对应 Clash 端口打开 OAuth 链接，确保双端出口 IP 100% 一致** |
| **2** | **状态检查、查额度（Quota）与辅助对话漏套代理** | 打开账号页自动查额度时带着 OAuth Token 裸连 | 登录、状态检查、查额度、主控对话全部强制复用同一套 `boxUpstream` + `socks5-http-bridge` |
| **3** | **配置文件损坏或 ACL 异常时静默降级直连** | `node.json` / `accounts.json` 读坏后无报错，直接走机房默认网 | 严格 **Fail-Closed**：配置损坏、权限异常、未配专属代理一律直接阻断报错，绝不静默回落 |
| **4** | **账号 `settings.json` 里残留代理覆盖槽位代理** | 体检显示正常，实际 Claude 启动后被旧 `settings.json` 里的 `HTTP_PROXY` 覆盖 | 用 `node scripts/vps-exit-audit.mjs` 扫全部 `~/.claude*/settings.json`，清除残留代理字段；且遇到含 UTF-8 BOM / 损坏 JSON 时**先备份、绝不清空覆盖** |
| **5** | **复制「在终端接着聊」命令漏带代理** | 复制到终端一跑直接裸连 | 终端续聊命令必须携带该槽位回环桥接代理；含账密/SOCKS5 时严禁明文打印密码 |
| **6** | **只对“本次修改的槽位”去重，忽略已有槽位 & 写法差异** | 把 `claude/2` 已在用的代理又绑给 `codex/default`；或 `localhost:7898/` 与 `http://127.0.0.1:7898` 没认出是同一个 | 保存前对**全量槽位**做 URL 规范化（`localhost`→`127.0.0.1`、去尾斜杠）+ 实测出口 IP 全局唯一性校验 |
| **7** | **隔离浏览器没关就切绑定出口** | Chromium 复用已开进程，新窗口偷偷走旧 IP | 切换端口前先检测旧隔离 Chrome 进程，要求彻底关闭后再启动新窗口 |

---

## 四、进阶架构：原生 `bwrap` 跑账号 + Docker 只跑辅助重活（方案 C）

如果你想在同一台 32GB VPS 上**既跑多账号 Claude Code，又跑 FFmpeg 压片 / 10+ 无头浏览器 / Python 流水线**，切记不要把账号塞进 Docker（更不要为了嵌套 `bwrap` 给容器开 `--privileged`），推荐 **方案 C（物理职责分离）**：

- **带账号的业务（Claude / Codex）**：留在宿主机非 root `worker` 账户下，用原生 **`bubblewrap`（`bwrap`）+ 断网命名空间 + Unix Socket / `socks5-http-bridge` 住宅代理**；
- **不碰账号的脏活/重活（FFmpeg / Playwright 爬虫 / 数据处理）**：放 **Docker 容器**，走机房本机网络或按量动态代理池，**绝不消耗也不污染静态住宅 IP**。

### 方案 C 必须落地的 4 条硬隔离护栏（已集成进 `install/vps-bootstrap.sh --docker-coexist`）

1. **systemd `aux.slice` 资源总闸（防容器挤爆宿主机）**：
   - `/etc/docker/daemon.json` 强制写死 `"ipv6": false`、`"log-driver": "local"`、`"cgroup-parent": "aux.slice"`；
   - 32GB / 8 核机器参考配额：`aux.slice` 设 `MemoryMax=16G`、`CPUQuota=500%`（留足 14–16G 内存和 3 核给宿主机与 `bwrap` 单子）；FFmpeg 单容器再单独锁死 `--cpus=3` + `-threads 3` + 并发上限 1；无头浏览器容器配 `--shm-size=1g` 与 `--memory-swap=<同memory>`（禁吃 swap）。
2. **`nftables` 与 Docker 安全共存（绝不用全局 `flush ruleset`！）**：
   - 传统 `/etc/nftables.conf` 首行写 `flush ruleset` 会直接清空 Docker 的 NAT 与转发规则导致容器断网；必须改成**只管理独立表**（`table inet claude_defender_aux {}` + `flush table inet claude_defender_aux`），且日常运维用 `reload` / `nft -f`，**绝不执行 `systemctl stop nftables`**。
3. **内核层 `forward` 链封死跨污染**：
   - 容器流量走 `forward` 链而非 `output` 链；在 `forward` 链拦截 `docker0` / `br-*` 发往 **IPv6、内网段（RFC1918）、云元数据（`169.254.169.254`）、发信端口（25/465/587）** 以及 **你的全部静态住宅代理 IP**（从内核层确保容器爬虫永远碰不到 Claude 的静态住宅 IP）。
4. **权限与自动体检红线**：
   - 严禁将 `worker` 账户加入 `docker` 组（进 `docker` 组等价于 root）；
   - 定期运行 `node scripts/vps-exit-audit.mjs`，自动扫描所有运行中 Docker 容器的挂载目录——**一旦发现挂载了 `.claude*`、`.codex*` 或 `/home/worker`，立刻报 `BLOCK` 阻断！**

---

## 五、一键部署与上线前 5 项验收门禁

### 1. 一键装配（支持 `--dry-run` 预演）

```bash
git clone https://github.com/gouzikit/claude-defender.git
cd claude-defender

# 预演检查（零修改）
sudo bash install/vps-bootstrap.sh \
  --mode isp \
  --proxy "socks5h://user:pass@198.51.100.10:17301" \
  --tz America/New_York \
  --swap-gb 8 --force-swap \
  --enable-ufw --harden-ssh \
  --docker-coexist --aux-mem 16G --aux-cpu 500% \
  --block-proxy-ips 198.51.100.10,198.51.100.11 \
  --dry-run
```

> **安全细节**：`--harden-ssh` 会先核验 `/root/.ssh/authorized_keys` 或用户公钥文件非空，并通过 `sshd -t` 校验后才禁用密码登录，防止把自己锁在外面。如果本机通过 Clash 访问海外 VPS，记得在 Clash 规则里为该 VPS IP 添加 `IP-CIDR,<VPS_IP>/32,DIRECT,no-resolve`（防止机场节点掐断 22 端口 SSH）。

### 2. 登录任何 Claude / Codex 账号前，必过 5 项验收门禁

运行专用 VPS 体检脚本（支持同时验多条 `http://` 和 `socks5h://` 上游代理）：

```bash
# 宿主机基线 + Docker 共存 + settings.json + 多槽位真实出口 IP 一次性验收
node scripts/vps-exit-audit.mjs \
  --proxies "socks5h://u1:p1@198.51.100.10:17301,http://u2:p2@198.51.100.11:26872"
```

**全部通过才允许开始登号**：
- [ ] 每条代理实测 `cdn-cgi/trace` 返回的 `ip=` 都是对应 **静态住宅 IPv4**（非机房 IP、非 IPv6、非受限地区）；
- [ ] 所有槽位出口 IP **两两互不相同**（0 碰撞）；
- [ ] 故意填错上游端口/密码时，桥接器返回 **`502 Bad Gateway`** 直接拒连（Fail-Closed，绝不回落直连）；
- [ ] `timedatectl` 时区已对齐出口地区（非 `UTC`），公网 IPv6 地址数 = `0`，`sshd -T` 确认 `passwordauthentication no`；
- [ ] 如装有 Docker：`daemon.json` 已写 `"ipv6": false`，运行中容器挂载审计 0 泄露，`worker` 不在 `docker` 组。

---

## 六、反向隧道接入与 VPS 到期清盘规范

### 1. NAT 后本机控制面安全接入 VPS（`ssh -R` 最小权限模式）
若你使用本机桌面控制面通过反向 SSH 隧道管理远端执行机（无需公网暴露本机，也无需额外组网软件）：
- **绝不把 `root` 私钥常驻在后台隧道进程里**；
- 在 VPS 上专门建立受限账户（如 `flowtunnel`），其 `authorized_keys` 写死：
  `restrict,port-forwarding,permitlisten="127.0.0.1:17690",command="/bin/false"`
  （只允许在远端回环监听指定端口，不能开 shell、不能执行命令、不能转发其他端口），并配合 `sshd` 心跳参数确保死连接自动释放端口；
- 首次连接采用主机指纹核对（TOFU），令牌经 `stdin` 传递，绝不出现在命令行参数或日志中。

### 2. ⚠️ 旧 VPS 到期/退租前必做「清盘 3 件套」
VPS 到期后磁盘会归服务商回收，**切忌直接放任到期不清理**！到期前务必执行：
1. **最终备份**：拉回任务历史、台账、业务数据（凭据和业务分离存放）；
2. **安全登出并检查残留**：
   ```bash
   node scripts/vps-exit-audit.mjs --retire-check
   ```
3. **彻底擦除敏感目录与密钥**：登出可用会话后，删除 `~/.claude*`、`~/.codex*`、`~/.claude-defender/`、机器人/飞书凭据、上游住宅代理账密文件及临时 SSH 私钥，确认无活 Token 残留在待回收磁盘上。
