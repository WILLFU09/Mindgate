# Mindgate · Serena 代码与记忆套件 (`v2.0.0`)

**[English](README.md)** | **简体中文**

> **专为 Google Antigravity 打造的双引擎代码与项目记忆守门人**：把 `claude-mem` 式的无感自动唤醒体验，与 [Serena](https://github.com/oraios/serena) 真实的 IDE 级 LSP 符号导航/重构合二为一，并内置双道防泄密安检门 —— **0 外部数据库、0 付费 API 账单、纯本地透明 `.serena/memories/*.md` 笔记**。

---

## 为什么做这个插件？

在 Antigravity 里直接裸用原版 Serena，日常有 **4 个明显痛点**：
1. **开新窗“不记事”**：哪怕项目里早就写好了 `.serena/memories/` 交接笔记，新开聊天窗口时只要你不主动提醒，AI 默认根本不知道去读。
2. **`/compact` 压缩后“断片”**：长会话一旦触发手动或自动压缩，早先读过的项目红线容易被冲淡遗忘。
3. **记两句话“杀鸡用牛刀”**：哪怕只是看一眼或改几行 Markdown 笔记，以前也得连走三轮 MCP 握手、拉起笨重的后台语言服务器，还经常弹出全仓扫描（Onboarding）干扰提示。
4. **防漏密码只靠“口头自觉”**：缺一道硬安检，容易误把飞书/Slack Webhook、API 密钥或私钥写进记忆文件落盘。

`Mindgate v2.0` 用一套**「轻量前台秘书 + 按需代码总工 + 双道防泄密门卫」**一次性把上面 4 个痛点全部打通：

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                           Mindgate (v2.0.0)                                │
├─────────────────────────────────────┬──────────────────────────────────────┤
│  通道 A：零 LSP 极速记忆管家        │  通道 B：按需唤醒 Serena LSP 总工    │
│  (`serena_mem.py` + 四事件钩子)     │  (`serena-kit_serena-kit` REPL MCP)  │
├─────────────────────────────────────┼──────────────────────────────────────┤
│ • SessionStart 开窗自动递 <=3.8KB   │ • 跨文件语义跳转定义                 │
│   脱敏记忆目录卡（~50-80ms 秒回）   │ • 全仓调用链精准追踪                 │
│ • PreInvocation 在 `/compact` 压缩  │ • 跨文件安全改名与函数体替换         │
│   后下一轮自动补回项目记忆目录      │ • 裁剪冗余文件/终端工具，默认附加    │
│ • PostToolUse + Stop 按文件版本精准 │   `--add-mode no-onboarding` 静默无  │
│   拦截明文密码与断链，不误伤只读副手│   弹窗、关闭后台网页与遥测           │
└─────────────────────────────────────┴──────────────────────────────────────┘
```

---

## 与主流开源记忆插件对比

| 方案 | 底层怎么存 | 核心强项 | 明显短板 | 额外费用 |
|---|---|---|---|---|
| **`Mindgate`** | 纯明文 `.serena/memories/*.md` + LSP | **开窗/压缩自动唤醒 + 真代码语法树重构 + 双重防漏密码门卫**；笔记肉眼随时可读可改 | 聚焦项目级记忆（不做闲聊碎碎念向量库） | **0 元**（免数据库） |
| **原版 `oraios/serena`** | 纯明文 `.serena/memories/*.md` + LSP | 跨文件代码符号分析强 | 开新窗不自动读记忆；纯读写笔记流程偏重 | **0 元** |
| **`claude-mem`** | 本地 SQLite + Chroma 向量库 | 生命周期钩子全自动塞摘要 | 无代码 LSP 重构能力；黑盒库用久易攒废话 | **0 元**（需本地库） |
| **`Mem0` / `OpenMemory`** | 向量库 + 大模型提炼 | 跨软件记个人偏好 | 每次提炼需调大模型 API，不懂代码调用链 | **需付费 API / 云账号** |
| **`Graphiti` (Zep)** | Neo4j / FalkorDB 时序图数据库 | 时间线实体推理强 | 需挂图数据库容器，运维重且极吃 Token | **高成本** |

---

## 10 秒一键安装（支持 Windows / macOS / Linux）

### 1. 前置准备：用 `uv` 安装 Serena

如果电脑上还没装过 [Serena](https://github.com/oraios/serena)：

```bash
uv tool install "git+https://github.com/oraios/serena"
```

### 2. 一键安装并自动跑通 9 关自测

克隆仓库后运行安装脚本（自动识别本机 `uv` 下的 Python 与 `serena` 路径、自动绕开 Windows 微软商店 `9009` 假 Python 陷阱、自动兼容含空格用户名路径，并跑完 9 关全隔离自测）：

**Windows（PowerShell 或双击 `install.bat`）：**
```powershell
git clone https://github.com/WILLFU09/Mindgate.git
cd Mindgate
.\install.bat
```

**macOS / Linux：**
```bash
git clone https://github.com/WILLFU09/Mindgate.git
cd Mindgate
chmod +x install.sh && ./install.sh
```

装好后打开 Antigravity 左侧 **自定义（Customizations）→ 插件（Plugins）**，即可看到 **Mindgate · Serena 代码与记忆套件 (`serena-kit`)** 已启用，随时可一键开关。

如需卸载：
```powershell
.\install.bat --uninstall   # macOS/Linux: ./install.sh --uninstall
```

---

## 日常常用管家命令（零 LSP 毫秒级执行）

```bash
# 查看项目记忆目录与引用关系
python ~/.gemini/config/plugins/serena-kit/scripts/serena_mem.py index --workspace "<项目路径>"

# 全量体检（明文密钥扫描 + `mem:xxx` 断链检查）
python ~/.gemini/config/plugins/serena-kit/scripts/serena_mem.py audit --workspace "<项目路径>"

# 安全清理 ~/.serena/serena_config.yml 中已删除的失效项目（全程加锁、保注释、保 auth_secret）
python ~/.gemini/config/plugins/serena-kit/scripts/serena_mem.py sync-registry --apply
```

*(Windows 下请使用安装器回显的 `serena-agent\Scripts\python.exe` 路径执行，插件内的 `SKILL.md` 已自动为你填好精确命令。)*

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源；底层语言服务由用户自行安装的 [oraios/serena](https://github.com/oraios/serena) 提供并遵循其各自开源协议。
