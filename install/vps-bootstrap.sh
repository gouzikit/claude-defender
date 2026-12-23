#!/usr/bin/env bash
# Claude Defender — 路线 C（海外独立 Ubuntu/Debian VPS 远端执行机/开发机）生产级一键装配脚本
# 支持两种出口模式 + 可选 Docker 辅助服务安全共存（方案 C：账号走宿主机/bwrap + 住宅代理，辅助重活走 Docker）：
#   --mode native                     原生双 ISP / 静态住宅 VPS（直出即干净 IP）
#   --mode isp --proxy <url>          常规云主机 + 外挂静态住宅 ISP（支持 http:// 与 socks5h:// 桥接）
#
# 用法示例：
#   sudo bash install/vps-bootstrap.sh --mode native --enable-ufw --harden-ssh
#   sudo bash install/vps-bootstrap.sh --mode isp --proxy http://127.0.0.1:7898 --tz America/New_York --enable-ufw
#   sudo bash install/vps-bootstrap.sh --mode isp --proxy-file /root/.claude-defender/upstream.proxy \
#     --swap-gb 8 --force-swap --harden-ssh --docker-coexist --aux-mem 16G --aux-cpu 500% \
#     --block-proxy-ips 198.51.100.10,198.51.100.11
#   sudo bash install/vps-bootstrap.sh --dry-run
set +x
set -euo pipefail

MODE="native"
PROXY_URL=""
PROXY_FILE=""
TARGET_TZ=""
SWAP_GB="4"
FORCE_SWAP="0"
SSH_PORT="22"
ENABLE_UFW="0"
HARDEN_SSH="0"
DOCKER_COEXIST="0"
AUX_MEM="16G"
AUX_CPU="500%"
BLOCK_PROXY_IPS=""
INSTALL_CLAUDE_CLI="0"
ENABLE_WORKSPACE_SANDBOX="0"
DRY_RUN="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)            MODE="${2:-native}"; shift 2 ;;
    --proxy)           PROXY_URL="${2:-}"; shift 2 ;;
    --proxy-file)      PROXY_FILE="${2:-}"; shift 2 ;;
    --tz)              TARGET_TZ="${2:-}"; shift 2 ;;
    --swap-gb)         SWAP_GB="${2:-4}"; shift 2 ;;
    --force-swap)      FORCE_SWAP="1"; shift ;;
    --ssh-port)        SSH_PORT="${2:-22}"; shift 2 ;;
    --enable-ufw)      ENABLE_UFW="1"; shift ;;
    --harden-ssh)      HARDEN_SSH="1"; shift ;;
    --docker-coexist)  DOCKER_COEXIST="1"; shift ;;
    --aux-mem)         AUX_MEM="${2:-16G}"; shift 2 ;;
    --aux-cpu)         AUX_CPU="${2:-500%}"; shift 2 ;;
    --block-proxy-ips) BLOCK_PROXY_IPS="${2:-}"; shift 2 ;;
    --enable-workspace-sandbox) ENABLE_WORKSPACE_SANDBOX="1"; shift ;;
    --install-claude)  INSTALL_CLAUDE_CLI="1"; shift ;;
    --dry-run)         DRY_RUN="1"; shift ;;
    -h|--help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *) echo "[vps-bootstrap] 未知参数" >&2; exit 1 ;;
  esac
done

if [[ "$MODE" != "native" && "$MODE" != "isp" ]]; then
  echo "[vps-bootstrap] --mode 仅支持 native 或 isp" >&2
  exit 1
fi
if [[ -n "$PROXY_URL" && -n "$PROXY_FILE" ]]; then
  echo "[vps-bootstrap] --proxy 与 --proxy-file 只能二选一" >&2
  exit 1
fi
if [[ -n "$PROXY_FILE" ]]; then
  if [[ ! -f "$PROXY_FILE" || -L "$PROXY_FILE" ]]; then
    echo "[vps-bootstrap] 代理凭据文件不存在：${PROXY_FILE}" >&2
    exit 1
  fi
  if [[ "$(stat -c '%a' "$PROXY_FILE" 2>/dev/null || echo invalid)" != "600" ]]; then
    echo "[vps-bootstrap] 代理凭据文件权限必须为 0600：${PROXY_FILE}" >&2
    exit 1
  fi
  PROXY_URL="$(sed -n '/^[[:space:]]*#/d; /^[[:space:]]*$/d; { s/[[:space:]]*$//; p; q; }' "$PROXY_FILE")"
fi
if [[ -z "$PROXY_FILE" && "$PROXY_URL" == *'@'* ]]; then
  echo "[vps-bootstrap] 代理凭据不得放在命令行或环境变量，请写入权限为 0600 的 --proxy-file" >&2
  exit 1
fi
if [[ "$MODE" == "isp" && -z "$PROXY_URL" ]]; then
  echo "[vps-bootstrap] --mode isp 必须同时指定 --proxy <url> 或 --proxy-file <0600文件>" >&2
  exit 1
fi

if [[ -n "$PROXY_URL" ]]; then
  if [[ "$MODE" != "isp" || ! "$PROXY_URL" =~ ^(https?|socks5h?)://[^[:space:]]+$ ]]; then
    echo "[vps-bootstrap] ISP 代理格式或模式错误" >&2
    exit 1
  fi
  # curl 的 socks5 会在本地解析目标，统一交给上游。
  if [[ "$PROXY_URL" == socks5://* ]]; then PROXY_URL="socks5h:${PROXY_URL#socks5:}"; fi
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI_PATH="${REPO_ROOT}/scripts/claude-defender.mjs"
BRIDGE_PATH="${REPO_ROOT}/scripts/socks5-http-bridge.mjs"
VPS_AUDIT_PATH="${REPO_ROOT}/scripts/vps-exit-audit.mjs"
TARGET_USER="${SUDO_USER:-${USER:-$(id -un)}}"
TARGET_HOME=""
if command -v getent >/dev/null 2>&1; then
  TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
fi
if [[ -z "$TARGET_HOME" && "$TARGET_USER" == "root" ]]; then TARGET_HOME="/root"; fi
if [[ -z "$TARGET_HOME" || "$TARGET_HOME" != /* ]]; then
  echo "[vps-bootstrap] 无法安全解析目标用户家目录：${TARGET_USER}" >&2
  exit 1
fi

# 不输出代理地址或探测到的实际地址。
run_cmd() {
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "  [DRY-RUN] $*"
  else
    "$@"
  fi
}

step() { printf "\n==> %s\n" "$1"; }
ok()   { printf "  [OK] %s\n" "$1"; }
warn() { printf "  [!]  %s\n" "$1"; }
die()  { printf "  [FAIL] %s\n" "$1" >&2; exit 1; }

echo "============================================================"
echo "  Claude Defender · 路线 C（海外独立 VPS 生产级一键装配）"
echo "============================================================"
echo "  出口模式: ${MODE}  |  目标用户: ${TARGET_USER}  |  SSH端口: ${SSH_PORT}"
[[ -n "$PROXY_URL" ]] && echo "  已指定代理"
[[ "$DOCKER_COEXIST" == "1" ]] && echo "  Docker 共存: 启用（aux.slice 总闸 ${AUX_MEM} / ${AUX_CPU} + 独立 nftables 表）"
[[ "$DRY_RUN" == "1" ]] && warn "当前处于 --dry-run 预演模式，不会改动系统。"

if [[ "$DRY_RUN" != "1" && "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[vps-bootstrap] 请使用 sudo 运行本脚本（或加 --dry-run 预览）。" >&2
  exit 1
fi

# 1. 实测当前出口 IP 质量与自动识别出口时区
step "1/9 实测 VPS 出口 IP 质量与地区"
DETECTED_TZ=""
if [[ "$DRY_RUN" != "1" ]] && command -v curl >/dev/null 2>&1; then
  if [[ "$MODE" == "isp" && -n "$PROXY_URL" ]]; then
    # Keep the proxy URL out of argv and process listings. Curl reads this
    # one-line config from stdin and still resolves the business host remotely
    # when the URL uses socks5h://.
    CURL_PROXY_CONFIG="$(printf '%s' "$PROXY_URL" | sed 's/\\/\\\\/g; s/"/\\"/g')"
    IP_JSON="$(printf 'proxy = "%s"\n' "$CURL_PROXY_CONFIG" | curl -q -4 -fsS --max-time 10 --noproxy "" -K - https://ipinfo.io/json 2>/dev/null || true)"
  else
    IP_JSON="$(curl -q -4 -fsS --max-time 10 https://ipinfo.io/json 2>/dev/null || true)"
  fi
  if [[ -n "$IP_JSON" ]]; then
    IP_ADDR="$(printf '%s' "$IP_JSON" | sed -n 's/.*"ip"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
    IP_CC="$(printf '%s' "$IP_JSON" | sed -n 's/.*"country"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
    IP_ORG="$(printf '%s' "$IP_JSON" | sed -n 's/.*"org"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
    DETECTED_TZ="$(printf '%s' "$IP_JSON" | sed -n 's/.*"timezone"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
    if [[ "$MODE" == "isp" && -z "$IP_ADDR" ]]; then die "未取得代理探测证据"; fi
    ok "出口探测完成"
  else
    if [[ "$MODE" == "isp" ]]; then die "代理探测失败，停止安装"; fi
    warn "未能获取出口信息"
  fi
fi

# 2. 防 OOM 失联 Swap + 文件描述符上限（支持 10+ 并发与无头浏览器）
step "2/9 检查内存并配置防 OOM Swap（目标 ${SWAP_GB}GB）与文件描述符上限"
MEM_MB="$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 4096)"
SWAP_MB="$(awk '/SwapTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
echo "  当前物理内存: ${MEM_MB}MB  |  已有 Swap: ${SWAP_MB}MB"
if (( (MEM_MB < 4096 || FORCE_SWAP == 1) && SWAP_MB < 1024 )) && [[ ! -f /swapfile ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "  [DRY-RUN] 创建 ${SWAP_GB}G /swapfile 并写入 /etc/fstab"
  else
    fallocate -l "${SWAP_GB}G" /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=$((SWAP_GB * 1024)) status=none
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    ok "已启用 ${SWAP_GB}GB /swapfile（防高并发构建/无头浏览器触发 OOM 导致 SSH 失联）"
  fi
else
  ok "内存或 Swap 已满足要求，跳过创建（32G 机型如需强制 8G Swap 可传 --swap-gb 8 --force-swap）"
fi

LIMITS_FILE="/etc/security/limits.d/99-claude-defender.conf"
if [[ "$DRY_RUN" == "1" ]]; then
  echo "  [DRY-RUN] 写入 ${LIMITS_FILE}（nofile 65535）"
else
  cat > "$LIMITS_FILE" <<'EOF'
* soft nofile 65535
* hard nofile 65535
root soft nofile 65535
root hard nofile 65535
EOF
  ok "已调大文件描述符上限至 65535（${LIMITS_FILE}）"
fi

# 3. 安装基础工具与 Node.js 18+
step "3/9 安装基础研发套件与 Node.js 18+"
if command -v apt-get >/dev/null 2>&1; then
  run_cmd apt-get update -y
  run_cmd apt-get install -y curl git ca-certificates tmux ufw locales nftables
  if ! command -v node >/dev/null 2>&1 || ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)'; then
    run_cmd apt-get install -y nodejs
  fi
  if [[ "$INSTALL_CLAUDE_CLI" == "1" ]] && ! command -v npm >/dev/null 2>&1; then
    run_cmd apt-get install -y npm
  fi
  if [[ "$DRY_RUN" != "1" ]]; then
    if ! command -v node >/dev/null 2>&1; then die "系统仓库未提供 Node.js，请安装 Node.js 18+ 后重试"; fi
    NODE_MAJOR="$(node -v | sed 's/^v//' | cut -d. -f1)"
    if [[ -z "$NODE_MAJOR" || "$NODE_MAJOR" -lt 18 ]]; then
      die "系统仓库中的 Node.js 版本过旧（需要 18+，当前 v${NODE_MAJOR:-?}），未执行未校验的远程安装脚本"
    fi
  fi
  ok "Node.js / tmux / git / ufw / nftables 就绪"
else
  warn "非 Debian/Ubuntu 系统，请手动确保已安装 node>=18, git, curl, tmux。"
fi

# 4. 禁用公网 IPv6 + 对齐出口时区（绝不留在 Etc/UTC）
step "4/9 启用 IPv4-Only（禁用 IPv6）并对齐出口时区"
SYSCTL_FILE="/etc/sysctl.d/99-claude-defender-ipv4.conf"
if [[ "$DRY_RUN" == "1" ]]; then
  echo "  [DRY-RUN] 写入 ${SYSCTL_FILE}（all/default/lo.disable_ipv6=1）并执行 sysctl --system"
else
  cat > "$SYSCTL_FILE" <<'EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
EOF
  sysctl --system >/dev/null
fi
FINAL_TZ="${TARGET_TZ:-${DETECTED_TZ:-America/New_York}}"
if command -v timedatectl >/dev/null 2>&1; then
  run_cmd timedatectl set-timezone "$FINAL_TZ"
fi
ok "已禁用 IPv6 并将时区对齐为 ${FINAL_TZ}（即便机房在美西，也应与美东住宅出口保持一致）"

# 5. 安全 SSH 加固（先确认已有非空 authorized_keys 才禁密码，防止锁死！）
step "5/9 SSH 密钥安全加固（仅在确认已有公钥后关闭密码登录）"
if [[ "$HARDEN_SSH" == "1" ]]; then
  AUTH_KEYS_OK="0"
  for kf in "/root/.ssh/authorized_keys" "${TARGET_HOME}/.ssh/authorized_keys"; do
    if [[ -s "$kf" ]]; then
      AUTH_KEYS_OK="1"
      break
    fi
  done
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "  [DRY-RUN] 核验 authorized_keys 非空后写入 /etc/ssh/sshd_config.d/00-claude-defender-ssh.conf（PasswordAuthentication no, PermitRootLogin prohibit-password）并重载 sshd"
  elif [[ "$AUTH_KEYS_OK" != "1" ]]; then
    warn "未检测到非空 authorized_keys，出于防锁死保护已跳过关闭密码登录！请先导入 SSH 公钥后再加 --harden-ssh。"
  else
    mkdir -p /etc/ssh/sshd_config.d
    cat > /etc/ssh/sshd_config.d/00-claude-defender-ssh.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
ClientAliveInterval 30
ClientAliveCountMax 3
EOF
    if sshd -t; then
      systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
      ok "已关闭密码登录并强制仅公钥认证（sshd -t 校验通过）"
    else
      rm -f /etc/ssh/sshd_config.d/00-claude-defender-ssh.conf
      warn "sshd -t 校验失败，已自动回滚 SSH 加固配置"
    fi
  fi
else
  warn "未传 --harden-ssh，跳过 SSH 密码登录关闭（确认私钥能登录后建议加 --harden-ssh）。"
fi

# 6. 安全 UFW 入站防火墙（先放行当前 SSH 端口，绝不断连！）
step "6/9 配置 VPS 安全入站防火墙"
if [[ "$ENABLE_UFW" == "1" ]]; then
  run_cmd ufw default deny incoming
  run_cmd ufw default allow outgoing
  run_cmd ufw allow "${SSH_PORT}/tcp"
  run_cmd ufw --force enable
  ok "UFW 已启用：默认拒绝入站，已放行 SSH 端口 ${SSH_PORT}/tcp"
else
  warn "未传 --enable-ufw，暂未修改 UFW（如需一键锁紧入站，请加 --enable-ufw --ssh-port ${SSH_PORT}）。"
fi

# 7. 可选：Docker 辅助服务共存加固（方案 C：aux.slice 资源总闸 + 独立 nftables 表防串号）
step "7/9 Docker 辅助服务安全共存配置（方案 C）"
if [[ "$DOCKER_COEXIST" == "1" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "  [DRY-RUN] 写入 /etc/systemd/system/aux.slice（MemoryMax=${AUX_MEM}, CPUQuota=${AUX_CPU}）"
    echo "  [DRY-RUN] 写入 /etc/docker/daemon.json（ipv6:false, log-driver:local, cgroup-parent:aux.slice）"
    echo "  [DRY-RUN] 生成独立表 /etc/nftables.d/claude-defender-docker.nft（不含 flush ruleset，forward 链拦截内网/元数据/发信/IPv6/静态住宅代理 IP）"
  else
    cat > /etc/systemd/system/aux.slice <<EOF
[Unit]
Description=Resource-capped slice for auxiliary Docker workloads (FFmpeg / headless browsers)
Before=slices.target

[Slice]
MemoryMax=${AUX_MEM}
CPUQuota=${AUX_CPU}
EOF
    systemctl daemon-reload 2>/dev/null || true

    mkdir -p /etc/docker
    node -e '
      const fs = require("fs");
      const p = "/etc/docker/daemon.json";
      let cur = {};
      if (fs.existsSync(p)) {
        try {
          cur = JSON.parse(fs.readFileSync(p, "utf8"));
          if (!cur || typeof cur !== "object" || Array.isArray(cur)) throw Error();
        } catch {
          fs.copyFileSync(p, p + ".corrupt-" + Date.now(), fs.constants.COPYFILE_EXCL);
          throw Error("Docker daemon.json 无效，拒绝覆盖");
        }
      }
      cur.ipv6 = false;
      cur["log-driver"] = cur["log-driver"] || "local";
      cur["cgroup-parent"] = "aux.slice";
      fs.writeFileSync(p, JSON.stringify(cur, null, 2) + "\n", "utf8");
    '

    mkdir -p /etc/nftables.d
    BLOCK_RULES=""
    if [[ -n "$BLOCK_PROXY_IPS" ]]; then
      IFS=',' read -ra IPS <<< "$BLOCK_PROXY_IPS"
      for ip in "${IPS[@]}"; do
        ip="$(echo "$ip" | xargs)"
        [[ -n "$ip" ]] && BLOCK_RULES="${BLOCK_RULES}    ip daddr ${ip} reject comment \"block-docker-to-claude-isp\"\n"
      done
    fi

    cat > /etc/nftables.d/claude-defender-docker.nft <<EOF
# Claude Defender Docker-safe nftables table
# IMPORTANT: Never put global \`flush ruleset\` here (it wipes Docker NAT/FORWARD rules).
# Apply with: nft -f /etc/nftables.d/claude-defender-docker.nft  (never \`systemctl stop nftables\`)
table inet claude_defender_aux {}
flush table inet claude_defender_aux

table inet claude_defender_aux {
  chain docker_egress_guard {
    type filter hook forward priority -10; policy accept;
    iifname { "docker0", "br-*" } ct state established,related accept
    # Drop all IPv6 from Docker bridges
    iifname { "docker0", "br-*" } meta nfproto ipv6 drop
    # Block cloud metadata & private RFC1918 networks from Docker containers
    iifname { "docker0", "br-*" } ip daddr { 169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } drop
    # Block mail ports
    iifname { "docker0", "br-*" } tcp dport { 25, 465, 587 } drop
$(printf '%b' "$BLOCK_RULES")  }
}
EOF
    nft -f /etc/nftables.d/claude-defender-docker.nft 2>/dev/null || warn "nftables 规则已生成至 /etc/nftables.d/claude-defender-docker.nft，请确认内核支持 nft 后手动加载"
    ok "Docker 共存防护已落地：aux.slice (${AUX_MEM} / ${AUX_CPU}) + daemon.json (ipv6:false) + 独立 nftables forward 护栏"
  fi
else
  warn "未传 --docker-coexist，跳过 Docker 共存加固（若将来在本机跑 FFmpeg/无头浏览器容器，强烈建议启用）。"
fi

# 8. 配置 Claude Defender 槽位、防遥测与可选 Claude Code CLI
step "8/9 配置防遥测、代理桥接提示与可选 Claude Code CLI"
if [[ "$DRY_RUN" == "1" ]]; then
  echo "  [DRY-RUN] harden + (可选) slots set / socks5-http-bridge 提示 + shell-init --apply"
else
  if [[ "$MODE" == "isp" && -n "$PROXY_URL" ]]; then
    PROXY_DIR="${TARGET_HOME}/.claude-defender"
    PROXY_FILE="${PROXY_DIR}/slot-default.proxy"
    sudo -u "$TARGET_USER" mkdir -p -m 700 -- "$PROXY_DIR"
    # 以目标用户写私有临时文件，避免 root 重定向跟随用户目录中的链接。
    TMP_PROXY="$(sudo -u "$TARGET_USER" mktemp -- "$PROXY_DIR/.slot-default.XXXXXXXX")"
    trap 'sudo -u "$TARGET_USER" rm -f -- "$TMP_PROXY"' EXIT
    printf '%s\n' "$PROXY_URL" | sudo -u "$TARGET_USER" tee -- "$TMP_PROXY" >/dev/null
    sudo -u "$TARGET_USER" mv -fT -- "$TMP_PROXY" "$PROXY_FILE"
    trap - EXIT
    unset PROXY_URL CURL_PROXY_CONFIG
    sudo -u "$TARGET_USER" node "$CLI_PATH" slots set --slot default --proxy-file "$PROXY_FILE" --tz "$FINAL_TZ"
    sudo -u "$TARGET_USER" node "$CLI_PATH" shell-init --shell bash --apply
  fi
  sudo -u "$TARGET_USER" node "$CLI_PATH" harden
  if [[ "$ENABLE_WORKSPACE_SANDBOX" == "1" && -f "${REPO_ROOT}/scripts/workspace-sandbox-guard.mjs" ]]; then
    install -d -m 0755 -o root -g root /usr/local/lib/claude-defender /etc/claude-defender
    [ ! -L /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs ] || die "守卫脚本目标不能是符号链接"
    install -o root -g root -m 0644 "${REPO_ROOT}/scripts/workspace-sandbox-guard.mjs" /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs
    if [[ ! -e /etc/claude-defender/sandbox-policy.json ]]; then
      printf '%s\n' '{"version":1,"mode":"cwd","allowSkillDirs":true,"extraReadOnlyRoots":[],"trustedMcpTools":[],"slots":{}}' > /etc/claude-defender/sandbox-policy.json
    fi
    [ ! -L /etc/claude-defender/sandbox-policy.json ] || die "策略文件不能是符号链接"
    chown root:root /etc/claude-defender/sandbox-policy.json
    chmod 0644 /etc/claude-defender/sandbox-policy.json
    NODE_BIN="$(command -v node || echo /usr/bin/node)"
    sudo -u "$TARGET_USER" "$NODE_BIN" /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs install \
      --apply --policy /etc/claude-defender/sandbox-policy.json --node-bin "$NODE_BIN" --script-path /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs
    chown root:root /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs /etc/claude-defender/sandbox-policy.json
    chmod 0644 /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs /etc/claude-defender/sandbox-policy.json
    ok "已安装只读不可篡改工作区沙箱 Hook（/usr/local/lib/claude-defender/workspace-sandbox-guard.mjs，兼容 bwrap）"
  fi
  if [[ "$INSTALL_CLAUDE_CLI" == "1" ]]; then
    npm install -g --registry=https://registry.npmjs.org/ @anthropic-ai/claude-code
  fi
fi

# 9. 运行 VPS 专项防封体检并输出本地 ~/.ssh/config 保活片段
step "9/9 运行 VPS 防封体检并生成本地 SSH 保活配置"
if [[ "$DRY_RUN" != "1" ]]; then
  sudo -u "$TARGET_USER" node "$CLI_PATH" audit || true
  if [[ -f "$VPS_AUDIT_PATH" ]]; then
    AUDIT_ARGS=()
    if [[ "$MODE" == "isp" ]]; then AUDIT_ARGS+=(--proxies-file "$PROXY_FILE"); fi
    sudo -u "$TARGET_USER" node "$VPS_AUDIT_PATH" "${AUDIT_ARGS[@]}" || true
  fi
fi

echo ""
echo "🎉 路线 C（海外独立 VPS）装配完成！"
echo "👉 推荐将以下片段加入你本地电脑的 ~/.ssh/config（配合 VS Code Remote-SSH + tmux 永不断连）："
echo ""
cat <<EOF
Host claude-vps
  HostName <你的VPS公网IP或Tailscale地址>
  User ${TARGET_USER}
  Port ${SSH_PORT}
  IdentityFile ~/.ssh/<该机专属私钥>
  IdentitiesOnly yes
  ServerAliveInterval 30
  ServerAliveCountMax 3
EOF
echo ""
echo "👉 记住安全检查：在验证真实住宅出口 IP 与断代理 Fail-Closed 通过前，严禁在 VPS 上登录 Claude / Codex！"
echo "👉 SOCKS5H / 账密住宅代理安全启动示例："
echo "   node scripts/socks5-http-bridge.mjs --upstream-file ~/.claude-defender/slot-default.proxy --exec -- claude"
