# 混合架构实战：高纯净白名单专线 + 多号静态住宅 ISP + 机场高速分流

> 本指南沉淀自真实多账号高强度生产环境（4 条美国静态住宅 ISP + 1 条双跳 SSH 美国白名单专线 + 高速机场）的完整踩坑与最优工程落地。

---

## 一、三难困境与最优拓扑

当同时拥有**高纯净单出口白名单专线（如双跳 SSH / sing-box 专线）**、**多条静态住宅 ISP** 与 **高速机场** 时，常见两大误区：

1. **误区 A（直接用专线全局 TUN 覆盖 Clash）**：虽然 IP 纯净，但全机所有账号被挤回“多号共一 IP”，且 YouTube / npm / Docker 下载全部走慢速双跳专线，整体网速暴跌。
2. **误区 B（把 4 条静态住宅 ISP 串在白名单 IP 前面做中转）**：**这是最隐蔽的反模式！** Anthropic / Cloudflare 服务器只认**最终落地 IP**，4 个住宅串进同一个白名单出口后，所有账号在风控眼里依然共享同一个 IP，既彻底失去“一号一 IP”，又引入中国 → 机场 → 住宅 → 双跳机房的跨洲绕路高延迟。

### ✅ 最优解：全员收编进 Clash Verge Rev（Mihomo Meta），并联独立出口 + 按套餐分配 + 高速分流

```text
                        ┌──► 127.0.0.1:7904 (IPv4-Only 守卫) ──► :17904 ──► US白名单-自动优选
                        │       ├─ 平时健康：US-Whitelist-Direct (直连 → Hop1 → Hop2)
                        │       └─ 晚高峰丢包：US-Whitelist-Relay (机场前置 → Hop1 → Hop2)
                        │       （双分支最终出口 100% 锁定同一个白名单 IPv4，主力 Max 账号独占）
                        │
Claude 多账号 / 回环 ───┼──► 127.0.0.1:7898 ──► 静态住宅 ISP #1 (Pro 槽位 default)  ┐
                        ├──► 127.0.0.1:7901 ──► 静态住宅 ISP #2 (Pro 槽位 2)        ├──► AI前置-自动故障转移
                        ├──► 127.0.0.1:7902 ──► 静态住宅 ISP #3 (备用/第 5 槽位)    │    (外层住宅 IP 永不变)
                        ├──► 127.0.0.1:7903 ──► 静态住宅 ISP #4 (Pro 槽位 4 + GitHub)┘
                        │
日常上网 / 大流量下载 ──┴──► 127.0.0.1:7897 ──► 高速冲浪 (机场自动测速：YouTube / npm / PyPI / Docker)
```

---

## 二、四大关键实战踩坑与标准解法

### 坑 1：远端双栈 SSH 节点的“隐形 IPv6 漂移”（本机禁了 IPv6 仍不够！）

- **现象**：本机 Windows 已关闭公网 IPv6、Clash 也设了 `ipv6: false`，但通过 `:7904`（双跳 SSH 白名单）访问 `cloudflare.com` / `claude.ai` / `api.anthropic.com` 时，出口 IP 竟然变成了远端 VPS 自己的 IPv6（例如 Linode 的 `2a01:7e03::...`——该前缀属于 RIPE 欧洲段，部分 GeoIP 库会误判为欧洲，且偏离白名单 IPv4！）。
- **根因（两层叠加）**：
  1. 当本地代理端口把**域名**直接传给 SSH 出站，远端 `sshd` 自己调 `getaddrinfo()`，Linux 默认优先 `AAAA` IPv6 出网。
  2. 即使客户端先把域名解析成纯 IPv4（`CONNECT 104.16.x.x:443`）发给 Clash，只要 Mihomo 开启了 `sniffer.override-destination: true` + `parse-pure-ip: true`，Mihomo 会从 TLS ClientHello 里嗅探出 SNI 并**把纯 IPv4 改写回域名**，导致远端 `sshd` 再次走 IPv6！
- **标准解法（客户端零改远端 VPS 也能 100% 根治）**：
  1. Clash `sniffer` 保持 `parse-pure-ip: true`、`force-dns-mapping: true`，但将 **`override-destination` 设为 `false`**（既保留 TUN 下的纯 IP 域名分流匹配，又绝不篡改已解析好的纯 IPv4 隧道）。
  2. Clash 内部端口监听 `:17904`（直通 `US-WHITELIST-EXIT`），对外 `:7904` 运行零依赖本地守卫 [whitelist-ipv4-guard.mjs](../../../scripts/whitelist-ipv4-guard.mjs)：
     - 同一端口同时兼容 HTTP/HTTPS `CONNECT` 与 SOCKS5；
     - 所有域名均严格经 `:17904` 走海外 DoH（`1.1.1.1` / `8.8.8.8`）只查 `Type A`（零中国 DNS 泄露）；
     - 拒绝所有裸 IPv6 目标（返回 HTTP 403 / SOCKS5 0x02）；
     - 以纯 IPv4 转发 `CONNECT <ipv4>:<port>` 至 `:17904`，从数学上强制远端 `sshd` 100% 从白名单 IPv4 出网。
  3. Windows 侧可注册登录自启计划任务（无 UAC、无黑框）常驻后台。

### 坑 2：晚高峰白名单直连抖动，但健康探测写 `DIRECT` 会误判！

- **错误写法**：把 `DIRECT` 直接放进 `type: fallback` 策略组并用 `https://cp.cloudflare.com/generate_204` 测活——在中国大陆直连 `cp.cloudflare.com` 往往被阻断，导致永远误判 `DIRECT` 不可用。
- **正确写法（双分支同终点端到端探测）**：
  - 定义两条同终点 SSH 链：`US-Whitelist-Direct`（直连 → Hop1 → Hop2）与 `US-Whitelist-Relay`（机场前置 → Hop1 → Hop2）。
  - 将这两条完整链放进 `US白名单-自动优选`（`type: fallback`，`timeout: 3500`）与 `US白名单-最低延迟`（`type: url-test`，`tolerance: 150`）。
  - 健康探测端到端穿过 `Hop2` 访问 `cp.cloudflare.com/generate_204`：平时直连健康零额外中转开销，晚高峰直连一旦超时/丢包自动无缝切中转加速，**最终出口 IP 毫厘不变**。

### 坑 3：动态换主力 Max 号时的“一号一 IP + 防抖动”自动分配

- **需求**：希望高套餐账号（`max_20x` / `max_5x` / `max`）自动独占白名单 `:7904`，其余 `pro` 账号自动留在独立住宅 ISP（`7898 / 7901 / 7902 / 7903`），以后换了新的 Max 槽位能自动识别对齐。
- **实现原则**（见 [sync-tier-whitelist.mjs](../../../scripts/sync-tier-whitelist.mjs)）：
  - **绝不读/打印 Token**：仅读取本地 `.credentials.json` 中的 `subscriptionType` 与 `rateLimitTier`。
  - **严格零碰撞**：写入前硬断言任意两个槽位端口绝不重复；若独立端口不足直接中止。
  - **防抖动（Anti-Flapping）**：如果某个 Max 槽位只是临时退出登录导致凭据缺失，默认保留其 `:7904` 归属而不盲目踢回住宅池，避免同一账号在两个 IP 间反复横跳。
  - **全端联动**：在终端封装（PowerShell / Zsh）按 `.credentials.json` 修改时间指纹做毫秒级变更触发；在回环面板（`gouzikit/loop`）支持 `slot-proxy-sync-tier` 与 `whitelistProxy` 字段自动对齐。

### 坑 4：GitHub 账号因共用脏机场 IP 触发风控封禁

- **经验**：在 Clash 规则中将 `github.com` / `githubusercontent.com` / `githubassets.com` 锁定到独立的 `GITHUB-EXIT`（绑定一条干净静态美东住宅 ISP），避免 GitHub 登录和 `git push` 踩上万人骑机场 IP；同时如旧 GitHub 号被封，在主 Chrome 仅精准清理 `github.com` 域 Cookie 即可保留其余日常登录态，再用干净住宅 IP 登录新号。
- **远程桌面防断连**：在 TUN 模式下务必将 `GameViewer` / `ToDesk` / `SunloginClient` / `AnyDesk` / `rustdesk` 设为 `PROCESS-NAME,...,DIRECT`，防止代理规则接管远控流量导致黑屏断线。

### 坑 5：给静态住宅 ISP 选前置切到 `url-test`（最低延迟），结果反而变慢 3 倍！

- **实测现象**：把 `AI前置中转` 从 `AI前置-自动故障转移`（`fallback`）切到 `AI前置-最低延迟`（`url-test`）后，原本 3 秒内完成的双源美东住宅探针突然暴涨到 9.5 秒甚至偶发断流。
- **根因**：`url-test` 测的是机场节点到**近端 Cloudflare（港/新/日）**的 RTT，很容易选出一个「到香港 20ms、但跨太平洋去美东住宅绕路严重」的节点；而且每次 `interval` 测速抖动都会把正在跑的链式长连接切去另一个前置节点，直接引发 Claude Code SSE 流式 `ECONNRESET`。
- **标准解法**：
  - 静态住宅 ISP 与真家宽 SSH 的前置中转**固定选 `AI前置-自动故障转移`（`fallback`）**，按「美西/美国优质中继 → 日本中继 → 港 BGP/新加坡」排序，只在当前首选节点故障时才无缝切备；
  - `url-test` 仅留给不绑固定落地 IP 的 `高速冲浪`（YouTube / 下载 / npm）使用；
  - 对于原生美国家宽单跳 SSH 落地（无跨境优化回程），在 `US白名单-自动优选` 中将 `Relay`（走 `AI前置-自动故障转移`）排第一位、`Direct` 排第二位，实测冷建连即可稳定在 ~1.8s 内。

