# Mindgate (`v2.0.0`)

**English** | **[简体中文](README.zh-CN.md)**

> **Dual-engine code & memory lifecycle gatekeeper for Google Antigravity**: combines `claude-mem`-style automatic memory wakeup with [Serena](https://github.com/oraios/serena)'s real LSP symbol navigation & cross-file refactoring, guarded by a dual-stage secret & broken-reference gate — **0 external databases, 0 paid API keys, pure human-readable `.serena/memories/*.md`**.

---

## Why `Mindgate`?

Out of the box, using Serena inside Antigravity has four friction points:
1. **Cold-start amnesia**: Even when `.serena/memories/` exists in your repo, a new chat session doesn't know what notes exist unless you remind it every single time.
2. **Post-`/compact` amnesia**: Context compaction summarizes chat turns, causing earlier project guardrails to fade.
3. **Heavyweight overhead for simple note edits**: Reading or writing a 10-line Markdown note previously required a 3-turn MCP handshake (`initial_instructions` → `activate_project` → `serena_repl`) and spun up a background language server.
4. **No hard secret gate**: Nothing stopped an agent from accidentally saving live API keys, webhooks, or passwords into `.serena/memories/*.md`.

`Mindgate` solves all four in a single toggleable Antigravity plugin bundle (`serena-kit`):

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                           Mindgate (v2.0.0)                                │
├─────────────────────────────────────┬──────────────────────────────────────┤
│  Channel A: Zero-LSP Memory Butler  │  Channel B: On-Demand Serena LSP     │
│  (`serena_mem.py` + 4-Stage Hooks)  │  (`serena-kit_serena-kit` REPL MCP)  │
├─────────────────────────────────────┼──────────────────────────────────────┤
│ • SessionStart auto-injects <=3.8KB │ • Semantic go-to-definition          │
│   redacted memory index (~50-80ms)  │ • Whole-repo call-hierarchy tracing  │
│ • PreInvocation re-injects index    │ • Safe multi-file symbol rename &    │
│   once after `/compact`             │   body replacement                   │
│ • PostToolUse + Stop gate blocks    │ • Trimmed Antigravity slim context   │
│   leaked keys/webhooks & broken     │   (`--add-mode no-onboarding`, no    │
│   `mem:` links without false blame  │   duplicate shell/fs tools, headless)│
└─────────────────────────────────────┴──────────────────────────────────────┘
```

---

## Comparison with Mainstream Agent Memory Solutions

| Solution | Storage | Strengths | Trade-offs | Extra Cost |
|---|---|---|---|---|
| **`Mindgate`** | Plain `.serena/memories/*.md` + LSP | **Auto wakeup + real IDE AST/LSP refactoring + dual secret gate**; transparent Markdown | Project-scoped notes (not fuzzy chat diary) | **$0** (0 DB, 0 API) |
| **Vanilla `oraios/serena`** | Plain `.serena/memories/*.md` + LSP | Strong LSP symbol navigation | Doesn't auto-load on new chat or `/compact`; heavy for pure note I/O | **$0** |
| **`claude-mem`** | SQLite + Chroma vector DB | Automatic hook-driven capture & injection | No LSP code intelligence; vector DB can accumulate stale noise | **$0** (local DB) |
| **`Mem0` / `OpenMemory`** | Vector DB + LLM extraction | Cross-app personal preference recall | Requires LLM/Embedding API calls; blind to AST call graphs | **Paid API / Cloud** |
| **`Graphiti` (Zep)** | Neo4j / FalkorDB temporal graph | Rich temporal entity reasoning | Requires running graph DB containers + heavy token usage | **High** |

---

## Quick Start (Windows / macOS / Linux)

### 1. Prerequisite: Install Serena (`uv`)

If you haven't installed [Serena](https://github.com/oraios/serena) yet:

```bash
uv tool install "git+https://github.com/oraios/serena"
```

### 2. One-Command Plugin Install

Clone this repository and run the installer (auto-detects your `uv` Serena runtime, handles paths with spaces, installs to `~/.gemini/config/plugins/serena-kit`, and runs the 9-stage self-test suite):

**macOS / Linux:**
```bash
git clone https://github.com/WILLFU09/Mindgate.git
cd Mindgate
chmod +x install.sh && ./install.sh
```

**Windows (PowerShell or CMD):**
```powershell
git clone https://github.com/WILLFU09/Mindgate.git
cd Mindgate
.\install.bat
```

To uninstall at any time:
```bash
python3 install.py --uninstall   # or: .\install.bat --uninstall
```

---

## Key Security & Engineering Highlights

- **4-Event Lifecycle State Machine (`SessionStart` / `PreInvocation` / `PostToolUse` / `Stop`)**:
  - Zero output & zero session file churn on ordinary folders without `.serena/memories/`.
  - Streaming `blake2s` transcript prefix verification + `/fork` checkpoint alignment so forked sessions never double-inject on Turn 1.
  - Version-bound authorship tracking (`PostToolUse` records `(path, blake2s_digest)`) so concurrent read-only subagents are never falsely blamed and pre-existing `global/` memories are never destructively deleted.
- **Unified Span-Based Secret Gate (`serena_mem.py`)**:
  - Catches OpenAI/Anthropic/GitHub/AWS/Google/Slack/JWT tokens, Feishu/Slack/Discord webhooks, PEM/OpenSSH/PGP private key blocks, inline multi-field JSON secrets, YAML block scalars, short passwords, and CRLF multi-word passphrases across titles, bodies, filenames, CLI index output, and `Stop` alerts.
  - Strict ancestor reparse-point & Windows NTFS Junction (`mklink /J`) blocking + Win32 `CreateFileW` (`dwShareMode=0`) same-handle DACL readback before writing config backups.
- **In-Lock Round-Trip Registry Cleaner (`sync-registry`)**:
  - Uses `FileLock` + `ruamel.yaml` round-trip parsing to prune deleted project paths from `~/.serena/serena_config.yml` while preserving comments, CRLF/LF line endings, and `auth_secret` byte-for-byte.

---

## Running the Hermetic Test Suite

```bash
python3 -X utf8 plugin/scripts/selftest.py
```

Covers 9 isolated fault-injection stages: 4-event subprocess latency, CommonMark backtick/tilde fence balancing across byte budgets `1..80B`, multi-sink secret redaction, `>128` files & `>64KB` tail-secret detection, NTFS Junction escape prevention, 6-way concurrent lock contention, partial EOF JSONL recovery, zero-leak YAML error handling, and canceled-turn version isolation.

---

## License

Released under the [MIT License](LICENSE). Upstream [Serena](https://github.com/oraios/serena) is installed separately by the user under its own license.
