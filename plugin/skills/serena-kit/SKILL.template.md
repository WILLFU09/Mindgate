---
name: serena-kit
description: >-
  Operational guide for Serena Code & Memory Kit (v2.0): zero-LSP fast read/write/audit of `.serena/memories/*.md` project memories, safe registry cleanup, and on-demand `serena-kit_serena-kit` `serena_repl` symbolic navigation, reference tracing, and refactoring. Activate when reading/writing/auditing project memories, cleaning Serena registry config, or performing precise LSP symbol queries and multi-file refactoring.
---

# Serena Code & Memory Kit (`serena-kit v2.0`) Playbook

This plugin uses a **Dual-Engine Hybrid Architecture**: a zero-LSP local memory manager (`~50ms`) paired with an on-demand Serena LSP engine. Route each task to the right channel to save tokens and avoid unnecessary language-server startups.

## 1. Channel Selection Matrix

| Task | Recommended Channel | Overhead |
|---|---|---|
| List workspace memories or read memory files | Native `read_file` or `serena_mem.py index / read` | `~50ms`, `0` LSP |
| Create or update project memories (with secret & read-only gate) | `serena_mem.py write` | `~50ms`, `0` LSP |
| Audit memories for secret leaks or broken `mem:xxx` links | `serena_mem.py audit` | `~50ms`, `0` LSP |
| Prune deleted projects in `serena_config.yml` safely under lock | `serena_mem.py sync-registry --apply` | `~50ms`, `0` LSP |
| Go-to-definition, find all callers, rename/replace symbols across files | `serena-kit_serena-kit` MCP (`initial_instructions` → `activate_project` → `serena_repl`) | On-demand LSP |

> **Configured Local CLI Command**:
> - Memory CLI: `{{MEM_CLI_CMD}}`

---

## 2. Channel A: Zero-LSP Local Memory Manager (`serena_mem.py`)

```bash
# 1) List workspace memories and outgoing `mem:` references
{{MEM_CLI_CMD}} index --workspace "<abs_project_root>"

# 2) Read one or more memories by name (without .md suffix)
{{MEM_CLI_CMD}} read 00-project-map 01-architecture-guardrails --workspace "<abs_project_root>"

# 3) Safely write a memory (blocks secrets/webhooks/private keys/Junction escapes; creates .serena/.gitignore)
{{MEM_CLI_CMD}} write 02-module-notes --file "<draft_utf8.md>" --workspace "<abs_project_root>"

# 4) Full uncapped audit (secret scan + broken `mem:` reference check + >25KB size hints)
{{MEM_CLI_CMD}} audit --workspace "<abs_project_root>"

# 5) Prune deleted projects from ~/.serena/serena_config.yml (in-lock round-trip YAML preserving comments & auth_secret)
{{MEM_CLI_CMD}} sync-registry --apply
```

### Memory Naming & Desensitization Conventions

1. **Recommended Layering**:
   - `00-...`: Project overview, module boundaries, key entrypoints (prioritized in hook preview)
   - `01-...`: Architecture guardrails, environment baseline, hard invariants (prioritized in hook preview)
   - `02-...`: Verified runtime state, workflows, and operational runbooks
   - `03-...`: Module-scoped backlog or resolved pitfalls
2. **Cross-References**: Reference sibling memories with `` `mem:<name_without_md>` `` (e.g. `` `mem:01-architecture-guardrails` ``). Both `audit` and the `Stop` gate verify referential integrity automatically (ignoring examples inside fenced code blocks).
3. **Zero Plaintext Secrets**: Always use explicit placeholders (`API_KEY=[REDACTED]`, `Authorization: Bearer <token>`, `${API_KEY}`, or `.env` / `.dev.vars`). Never write live keys, tokens, private key blocks, passwords, or webhook URLs.

---

## 3. Channel B: On-Demand Serena LSP (`serena-kit_serena-kit`)

### Activation Sequence & Zero-Write Audit Stop Condition

1. Read tool schemas under `<appDataDir>/mcp/serena-kit_serena-kit/` (`initial_instructions.json`, `activate_project.json`, `serena_repl.json`);
2. Obtain a `session` ID via `call_mcp_tool` (`ServerName: "serena-kit_serena-kit"`, `ToolName: "initial_instructions"`) when needed;
3. Call `activate_project` with the verified absolute project root, confirm the active root matches, then invoke `serena_repl`.
   - **Strict Zero-Write Audit Stop Condition**: Upstream `activate_project` may create or update `.serena/project.yml` (or run project activation hooks). During strict zero-write audits, **do NOT call `activate_project`**; use Antigravity's native read-only tools (`read_file` / `grep_search`) instead.

### Token-Efficient REPL Idioms (Method-Specific Signatures)

```python
# 1) Inspect top-level symbol skeleton first (accepts relative_path, depth, max_answer_chars)
s.lsp.get_symbols_overview("src/service.py", depth=1, max_answer_chars=8000)

# 2) Locate target symbol without body (find_symbol accepts relative_path, max_matches, include_body)
s.lsp.find_symbol("process_request", relative_path="src/service.py", include_body=False, max_matches=5)

# 3) Read body only for the exact matched symbol
s.lsp.find_symbol("Service/process_request", relative_path="src/service.py", include_body=True, max_matches=1)

# 4) Trace all cross-file references (accepts name_path, relative_path, max_answer_chars)
s.lsp.find_referencing_symbols("Service/process_request", relative_path="src/service.py", max_answer_chars=8000)

# 5) Symbolic rename or body replacement (WRITE operations — forbidden in Plan/read-only mode!)
s.lsp.rename_symbol("Service/old_name", relative_path="src/service.py", new_name="new_name")
s.edit.replace_symbol_body("Service/process_request", relative_path="src/service.py", body="def process_request(...):\n    ...")
```

### Three Critical Quirks

- **`MemoryList` Wrapper**: `s.mem.list_memories()` returns a `MemoryList` object that renders as `<MemoryList object at 0x...>` inside tuples/dicts/comprehensions — always access `.memories` or `.read_only_memories`.
- **`0-based` Line Numbers**: `s.lsp` returns `0-based` line numbers, whereas native `read_file` uses `1-based` line numbers (`+1` when cross-referencing).
- **Verify Every Edit**: Always inspect `git diff` and run project tests/typechecks after `s.edit.*` or `lsp.rename_symbol`.
