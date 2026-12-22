# 工作区目录沙箱实战指南（Local CLI · 回环 Loop · 远端 VPS 三端统一）

光靠「一号一静态住宅 IP」能隔离**网络层**，但如果某个 Claude Code 账号在读写代码时越界翻看了宿主机其他目录（比如其他槽位的 `~/.claude-2/`、`~/.ssh/`、Clash `Script.js` 里的代理账密、或者无关业务文件夹），依然会造成：
1. **跨账号上下文串号**：一个账号把另一个账号的目录结构、`userID` 或凭据文件读进了 Anthropic 对话上下文；
2. **敏感凭据外泄**：代理账密、SSH 私钥、控制面令牌被误读上传；
3. **误改无关项目**：多单并发或自动模式下改乱其他文件夹。

`claude-defender` 内置零依赖 **`workspace-sandbox-guard.mjs`**（基于 Claude Code 原生 `PreToolUse` Hook，支持 **Fail-Closed 阻断**），让每个账号无论跑在 **本机终端**、**本机回环（Loop）** 还是 **远端 Linux VPS**，都严格遵循同一套沙箱边界：

---

## 一、三层防线：允许什么、封死什么？

| 类别 | 策略 | 说明 |
| :--- | :---: | :--- |
| **当前项目目录（`cwd` 或 `allowedRoots`）** | ✅ **可读写** | `Read` / `Edit` / `Write` / `Glob` / `Grep` / `Bash` 仅限工作区之内 |
| **Skill 与内置工具目录** | ✅ **只读放行** | 自动放行 `Skill` / `MCP` / `Agent` 工具调用，以及**只读**读取 `~/.agents/skills` 与当前槽位自己的 `skills/`、`commands/`、`agents/`、`plugins/`、`hooks/` |
| **工作区外的任意文件夹** | 🚫 **直接阻断（Exit 2）** | 拦截 `../` 越界、符号链接/目录联接逃逸、`~` 浏览家目录、跨盘符绝对路径（如从 `G:\project` 翻 `C:\Users\...\Desktop`） |
| **跨账号目录与凭据黑名单** | 🚫 **全局绝对封死** | 即使在允许路径下也一律禁读/禁写：其他槽位（`.claude-2`..`.claude-N`、`.codex`）、`.credentials.json`、`.claude.json`、`.ssh`、`.gnupg`、Clash `Script.js`、`VPSCLoop/control/node.json`、`node.token`、`accounts.json` |
| **防自毁（Self-Tampering）** | 🚫 **禁写保护** | 禁止 Claude 修改 `settings.json`、`sandbox-policy.json` 或 `workspace-sandbox-guard.mjs` 本身 |

---

## 二、两种沙箱模式（零摩擦 vs 静态钉死）

1. **动态工作区模式（`mode: "cwd"`，默认推荐，完美兼容回环与 VPS）**：
   - 每次在哪个项目目录启动（或回环派单到哪个项目目录 / `bwrap` 的 `/work`），该会话就被自动锁死在该项目目录内 + 只读 Skill 目录；
   - 无需每新建一个项目就改配置，却彻底杜绝翻看其他文件夹、其他账号目录与系统敏感文件。
2. **静态目录白名单模式（`mode: "allowlist"`，按账号钉死专属项目夹）**：
   - 可将某个账号严格钉死在指定的 1 个或多个项目目录下（只要在其他目录启动，或者尝试读写白名单外的任何路径，一律拦截）：
   ```bash
   # 将账号 2 严格限制在指定项目目录内，其他目录一律拒跑
   node scripts/workspace-sandbox-guard.mjs policy set \
     --slot 2 --mode allowlist --roots "G:\my-projects\demo1,C:\Users\you\sandbox-proj"

   # 查看当前策略与全部槽位安装状态
   node scripts/workspace-sandbox-guard.mjs status
   ```

---

## 三、三端统一落地方式

### 1. 本机多账号（Windows / macOS / Linux）+ 本机回环（Loop）
```bash
# 先预演（零修改）
node scripts/workspace-sandbox-guard.mjs install

# 正式安装到全部 ~/.claude* 槽位的 settings.json（自动备份、保留已有 Hook、拒绝覆盖损坏 JSON）
node scripts/workspace-sandbox-guard.mjs install --apply
```
- 安装后，本机终端（`claude-1..N`）与本机回环（`VPSCLoop`）在调用对应槽位时均会自动加载该 `PreToolUse` Hook（与回环自带的 `Bash` 审批 Hook 并行生效，任一拒绝即拦截）。

### 2. 远端 Linux VPS 执行机（兼容原生终端与 `bwrap` 沙箱）
在 Linux 执行机上，**强烈建议将守卫脚本放到 `/usr/local/lib/claude-defender/workspace-sandbox-guard.mjs`（`root:root 0644` 只读）**：
- 原因：`worker` 用户无法篡改脚本本身；同时 `/usr` 在 `bwrap` 沙箱中默认只读挂载，因此无论直接 SSH 跑 `claude` 还是经回环 `bwrap`（`cwd=/work`）派单，Hook 都能 100% 正常生效！

```bash
# 1. 以 root 安装只读脚本（所有 worker 不可修改，bwrap 内同样可读）
sudo mkdir -p /usr/local/lib/claude-defender
sudo install -m 0644 scripts/workspace-sandbox-guard.mjs /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs

# 2. 为 worker 账号下的全部 ~/.claude* 安装 Hook
sudo -u worker /opt/node22/bin/node /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs install \
  --apply --node-bin /opt/node22/bin/node \
  --script-path /usr/local/lib/claude-defender/workspace-sandbox-guard.mjs
```

---

## 四、实测验收（10 秒确认拦截生效）

```bash
# 1. 应放行（exit 0）：读项目内文件
echo '{"tool_name":"Read","cwd":"/work","tool_input":{"file_path":"/work/README.md"}}' \
  | node scripts/workspace-sandbox-guard.mjs --hook

# 2. 应拦截（exit 2）：读工作区外目录或 ~/.ssh
echo '{"tool_name":"Read","cwd":"/work","tool_input":{"file_path":"/etc/shadow"}}' \
  | node scripts/workspace-sandbox-guard.mjs --hook

# 3. 应拦截（exit 2）：Bash 尝试 cd 逃逸或偷看代理配置
echo '{"tool_name":"Bash","cwd":"/work","tool_input":{"command":"cat ~/.ssh/id_ed25519"}}' \
  | node scripts/workspace-sandbox-guard.mjs --hook
```
