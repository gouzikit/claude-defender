# v1.5.1 安全加固说明

## 出站目标检查

`WebFetch` 默认只允许公网 `https:`。策略可以显式放行公网 `http:`。回环、本地、链路本地、私网、CGNAT、云元数据、特殊用途 IPv4、所有 IPv6 字面量、非规范数字 IP 和内部域名后缀都会被拒绝。

`--hook` 模式不进行本地 DNS 查询。代理模式把域名原样交给上游解析，直连模式才允许本地解析复检。

## 本地桥接器

桥接器实例使用随机 `Proxy-Authorization` 令牌，并限制并发连接数、建连时间和隧道空闲时间。`--exec` 模式会把认证代理地址只注入子进程环境。桥接器异常关闭会终止关联子进程，上游故障不会降级直连。

含凭据的上游代理使用权限受限文件传入。命令行、日志、审计和示例配置只显示脱敏地址。桥接器的随机回环令牌只短时注入受控子进程，用于认证该子进程到本机桥接器。

## 配置与门禁

Chrome `Preferences` 和 `Local State` 解析失败时会先创建损坏备份并拒绝覆盖。`gate` 没有代理或没有新鲜出口探测证据时不会返回通过状态。

## 使用方式

```bash
chmod 600 ~/.claude-defender/upstream.proxy
node scripts/claude-defender.mjs gate --proxy-file ~/.claude-defender/upstream.proxy
node scripts/socks5-http-bridge.mjs --upstream-file ~/.claude-defender/upstream.proxy --exec -- claude login
node scripts/vps-exit-audit.mjs --proxies-file ~/.claude-defender/proxies.txt
```

## 生产策略与验证

- 守卫的 webFetchAllowHttp 默认关闭。用 webFetchAllowedHosts 限定可访问站点，用 trustedMcpTools 逐个授权。ReadMcpResourceTool 的授权允许整个工具访问资源。
- 桥接器从 DEFENDER_EGRESS_ALLOWED_HOSTS 读取逗号分隔的域名。通配符 *.example.org 只匹配子域。没有配置名单时仍检查字面量和内部域名。上游需对最终解析结果实施内网和元数据地址禁令，包括重定向后的目标。
- 默认最多 64 条隧道，建连 15 秒，空闲 60 秒。未认证返回 407，超限返回 503，建连超时返回 504，其他上游连接失败返回 502。
- 常驻模式的 Basic 用户名为 bridge，密码来自 --auth-file 指定的新文件，默认路径为 ~/.claude-defender/bridge-端口.token。请使用仅当前用户可访问的目录。退出时清理文件。支持环境代理的 CLI 可优先用 --exec。
- 通过门禁需要 60 秒内的有效探测。仅做端口检查或未配置代理不能作为通过证据。脚本不替代系统出站限制。
- 从仓库根目录运行 node --test scripts/claude-defender.test.mjs 和 bash -n install/vps-bootstrap.sh。安装脚本的测试使用模拟 curl，无须真实代理。

审计、探测和门禁的终端及 JSON 输出，以及 HTML 体检报告，会遮盖出口 IP 和代理认证信息。程序在内存中完成地址比对后再脱敏。脚本集成请使用碰撞标记和门禁结果，避免从展示字段读取原始 IP。
