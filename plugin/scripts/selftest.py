#!/usr/bin/env python3
"""Hermetic fault-injection & security regression suite for serena-kit v2.0.0."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from ruamel.yaml import YAML

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PLUGIN_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from serena_hook import _scan_transcript, run_hook  # noqa: E402
from serena_mem import (  # noqa: E402
    MAX_CARD_BYTES,
    close_markdown_fences,
    norm_path_key,
    redact_text,
    render_memory_card,
    scan_memory_text,
    sync_serena_registry,
    u8len,
)


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(f"ASSERTION FAILED: {msg}")


def _independent_commonmark_fence_balanced(md: str) -> bool:
    """Independent CommonMark fence checker (does NOT share code with implementation)."""
    open_ch = ""
    open_n = 0
    for raw_ln in md.splitlines():
        s = raw_ln.lstrip(" ")
        if len(raw_ln) - len(s) > 3:
            continue
        if not open_ch:
            if s.startswith("```"):
                n = len(s) - len(s.lstrip("`"))
                if "`" not in s[n:]:
                    open_ch, open_n = "`", n
            elif s.startswith("~~~"):
                n = len(s) - len(s.lstrip("~"))
                # CommonMark allows '~' inside tilde fence info strings!
                open_ch, open_n = "~", n
        else:
            if s.startswith(open_ch * open_n) and s.lstrip(open_ch).strip() == "":
                open_ch, open_n = "", 0
    return open_ch == ""


def _make_isolated_env(tmp_root: Path) -> dict[str, str]:
    fake_home = tmp_root / "fake_home"
    fake_serena = fake_home / ".serena"
    (fake_serena / "memories" / "global").mkdir(parents=True, exist_ok=True)
    pdata = tmp_root / "plugin_data"
    pdata.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["SERENA_KIT_HOME_OVERRIDE"] = str(fake_home)
    env["SERENA_HOME"] = str(fake_serena)
    env["SERENA_KIT_CANDIDATES_OVERRIDE"] = ""
    env["PLUGIN_DATA"] = str(pdata)
    env["PLUGIN_ROOT"] = str(PLUGIN_ROOT)
    return env


def _run_hook_subproc(cmd: str, payload: dict, env: dict[str, str]) -> tuple[dict, float]:
    t0 = time.perf_counter()
    shell_cmd = ["cmd.exe", "/d", "/s", "/c", cmd] if os.name == "nt" else ["sh", "-c", cmd]
    proc = subprocess.run(
        shell_cmd,
        input=json.dumps(payload, ensure_ascii=False),
        text=True,
        encoding="utf-8",
        capture_output=True,
        cwd=str(PLUGIN_ROOT),
        env=env,
        timeout=5,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _assert(proc.returncode == 0, f"Hook exited {proc.returncode}: stderr={proc.stderr!r}")
    out = proc.stdout.strip()
    _assert(bool(out), "Hook returned empty stdout")
    return json.loads(out), elapsed_ms


def _run_mem_cli(
    args: list[str],
    env: dict[str, str],
    stdin_text: str | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-X", "utf8", str(SCRIPTS_DIR / "serena_mem.py"), *args],
        input=stdin_text,
        text=True,
        encoding="utf-8",
        capture_output=True,
        cwd=str(cwd or PLUGIN_ROOT),
        env=env,
        timeout=15,
        check=False,
    )


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    plugin_json = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
    _assert(plugin_json["name"] == "serena-kit" and plugin_json["version"] == "2.0.0", "Manifest mismatch")

    mcp_file = PLUGIN_ROOT / ("mcp_config.json" if (PLUGIN_ROOT / "mcp_config.json").exists() else "mcp_config.template.json")
    mcp_args = json.loads(mcp_file.read_text(encoding="utf-8"))["mcpServers"]["serena-kit"]["args"]
    _assert("--add-mode" in mcp_args and "no-onboarding" in mcp_args, "Missing --add-mode no-onboarding")

    hooks_file = PLUGIN_ROOT / ("hooks.json" if (PLUGIN_ROOT / "hooks.json").exists() else "hooks.template.json")
    hooks_cfg = json.loads(hooks_file.read_text(encoding="utf-8"))["serena-memory-lifecycle"]
    _assert(hooks_cfg.get("enabled") is True, "Hook group disabled")
    fallback_cmd = f'"{sys.executable}" -X utf8 scripts/serena_hook.py' if " " in sys.executable else f"{sys.executable} -X utf8 scripts/serena_hook.py"
    cmds = {
        "SessionStart": hooks_cfg["SessionStart"][0]["command"].replace("{{HOOK_COMMAND}}", fallback_cmd),
        "PreInvocation": hooks_cfg["PreInvocation"][0]["command"].replace("{{HOOK_COMMAND}}", fallback_cmd),
        "PostToolUse": hooks_cfg["PostToolUse"][0]["hooks"][0]["command"].replace("{{HOOK_COMMAND}}", fallback_cmd),
        "Stop": hooks_cfg["Stop"][0]["command"].replace("{{HOOK_COMMAND}}", fallback_cmd),
    }

    with tempfile.TemporaryDirectory(prefix="serena_kit_v2_seal_") as tmp_str:
        tmp = Path(tmp_str).resolve()
        env = _make_isolated_env(tmp)
        saved_env = {k: os.environ.get(k) for k in ("SERENA_KIT_HOME_OVERRIDE", "SERENA_HOME", "SERENA_KIT_CANDIDATES_OVERRIDE", "PLUGIN_DATA")}
        for k in saved_env:
            os.environ[k] = env[k]

        try:
            # 1. All 4 hook commands subprocess smoke + zero session file churn on empty workspace
            empty_ws = tmp / "empty_ws"
            empty_ws.mkdir()
            for ev_name, ev_cmd in cmds.items():
                res, ms = _run_hook_subproc(
                    ev_cmd,
                    {"hookEventName": ev_name, "conversationId": f"cid-smoke-{ev_name}", "workspacePaths": [str(empty_ws)]},
                    env,
                )
                _assert(res == {}, f"Expected {{}} on empty dir for {ev_name}, got {res}")
                _assert(ms < 900.0, f"{ev_name} exceeded latency budget: {ms:.1f}ms")
            sess_root = Path(env["PLUGIN_DATA"]) / "sessions"
            _assert(not sess_root.exists() or list(sess_root.glob("*.json")) == [], "Empty dir should not churn session files")
            print("[PASS 1/9] 4 事件实际子进程启动、延迟预算与空工作区零磁盘写入校验通过")

            # 2. CommonMark fence closure including tilde info string with `~` across budgets 1..80
            samples = (
                "Hello world\n```py\nx = 1\n```\nTail",
                "Intro\n~~~py~1\n`mem:demo_inside_tilde_fence`\n",
                "plain\n````markdown\n# hi\n```still inside\n",
            )
            for sample in samples:
                for budget in range(1, 80):
                    out = close_markdown_fences(sample, budget)
                    _assert(u8len(out) <= budget, f"Byte budget {budget} exceeded: {u8len(out)}")
                    _assert(_independent_commonmark_fence_balanced(out), f"Unbalanced fence at budget={budget}: {out!r}")
            print("[PASS 2/9] CommonMark 反引号与含 `~` 波浪线围栏逐字节窗口（1~80B）独立平衡校验通过")

            # 3. Full secret scanner & redactor: 5-char password, space passphrase, blank-line YAML block, title, CLI error echo
            m_tok = "sk-proj-todoExampleEnvBypassTest123456"
            m_json1 = "RealJsonVal#WithHash999"
            m_json2 = "SecondInlineSecret88888"
            m_yaml_para1 = "BlockParaOneSecret"
            m_yaml_para2 = "BlockParaTwoAfterBlankLine"
            m_short_pw = "a9#Kp"
            m_space_pw = "correct horse battery staple"

            complex_doc = (
                f"# 标题藏密 {m_tok}\n"
                f'{{"api_key": "{m_json1}", "secret_key": "{m_json2}"}}\n'
                f"password = '{m_short_pw}'\n"
                f"passphrase: {m_space_pw}  # inline comment\n"
                f"client_secret: |\n  {m_yaml_para1}\n\n  {m_yaml_para2}\n"
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n"
            )
            hits = scan_memory_text(complex_doc)
            _assert(len(hits) >= 7, f"Expected >=7 secret spans, got {len(hits)}: {hits}")
            red_doc = redact_text(complex_doc)
            for mk in (m_tok, m_json1, m_json2, m_yaml_para1, m_yaml_para2, m_short_pw, m_space_pw, "b3BlbnNzaC1rZXkt"):
                _assert(mk not in red_doc, f"Redactor left secret {mk!r} exposed in:\n{red_doc}")

            # Verify invalid name / workspace error never echoes raw secret back
            bad_name_proc = _run_mem_cli(["read", f"../{m_tok}", "--workspace", str(empty_ws)], env)
            _assert(bad_name_proc.returncode != 0 and m_tok not in bad_name_proc.stderr, "CLI error echoed secret name!")
            print("[PASS 3/9] 5位短密码、含空格口令、跨空行YAML块、标题及错误回显全链路零泄密通过")

            # 4. >64KB file tail secret AND >128 files audit & Stop completeness!
            scale_ws = tmp / "scale_ws"
            scale_mem = scale_ws / ".serena" / "memories"
            scale_mem.mkdir(parents=True)
            for idx in range(130):
                (scale_mem / f"note_{idx:03d}.md").write_text(f"# Note {idx}\nClean content.\n", encoding="utf-8")

            # Baseline at 130 clean files
            run_hook({"hookEventName": "SessionStart", "conversationId": "cid-scale", "workspacePaths": [str(scale_ws)]})

            # Put a secret at byte ~70,000 (>65,536!) in note_129.md (#130th file!)
            tail_secret = "sk-proj-HiddenPast64KBAndPast128Files999999"
            big_payload = "# Large Note\n" + ("Safe filler line 1234567890.\n" * 2500) + f"\nAPI_KEY={tail_secret}\n"
            _assert(u8len(big_payload) > 68_000, "Big payload must exceed 64KiB")
            target_130 = scale_mem / "note_129.md"
            target_130.write_text(big_payload, encoding="utf-8")

            aud_130 = _run_mem_cli(["audit", "--workspace", str(scale_ws)], env)
            _assert(aud_130.returncode == 2 and "note_129" in aud_130.stdout, f"Audit missed #130 >64KB tail secret: {aud_130.stdout}")
            _assert(tail_secret not in aud_130.stdout, "Audit leaked raw tail secret!")

            run_hook({
                "hookEventName": "PostToolUse",
                "conversationId": "cid-scale",
                "workspacePaths": [str(scale_ws)],
                "stepIdx": 3,
                "toolCall": {"id": "tc-130", "name": "write_file", "args": {"Path": str(target_130)}},
            })
            stop_130 = run_hook({
                "hookEventName": "Stop",
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
                "conversationId": "cid-scale",
                "workspacePaths": [str(scale_ws)],
            })
            _assert(stop_130.get("decision") == "continue" and "note_129.md" in stop_130["reason"], f"Stop missed >64KB/#130: {stop_130}")
            _assert(tail_secret not in stop_130["reason"], "Stop.reason leaked raw tail secret!")
            print("[PASS 4/9] >128 份记忆全量枚举与 >64KB 文件尾部藏密在 audit 及 Stop 双重拦截通过")

            # 5. Mandatory Windows Junction test + conditional --if-digest on deleted file
            outside_dir = tmp / "outside_target"
            outside_dir.mkdir()
            if os.name == "nt":
                junc_ws = tmp / "junction_ws"
                junc_ws.mkdir()
                mk_junc = subprocess.run(
                    ["cmd.exe", "/c", "mklink", "/J", str(junc_ws / ".serena"), str(outside_dir)],
                    capture_output=True,
                    text=True,
                )
                _assert(mk_junc.returncode == 0, f"Failed to create test Junction on Windows: {mk_junc.stderr}")
                w_junc = _run_mem_cli(["write", "01-escape", "--stdin", "--workspace", str(junc_ws)], env, "# Escape\n")
                _assert(w_junc.returncode == 2, "Junction escape write must fail with exit code 2")
                _assert(list(outside_dir.iterdir()) == [], f"Files leaked into junction target: {list(outside_dir.iterdir())}")

            cond_ws = tmp / "cond_ws"
            cond_ws.mkdir()
            w1 = _run_mem_cli(["write", "00-doc", "--stdin", "--workspace", str(cond_ws)], env, "# V1\n")
            _assert(w1.returncode == 0, "Initial write failed")
            (cond_ws / ".serena" / "memories" / "00-doc.md").unlink()
            w_del_race = _run_mem_cli(
                ["write", "00-doc", "--stdin", "--workspace", str(cond_ws), "--if-digest", "deadbeef"],
                env,
                "# V2\n",
            )
            _assert(w_del_race.returncode == 1 and "CONFLICT" in w_del_race.stderr, "--if-digest must fail if target was deleted!")
            print("[PASS 5/9] Windows Junction 硬断言零落盘拦截与 --if-digest 删除竞态冲突检测通过")

            # 6. Concurrent PostToolUse path preservation + global deletion broken-ref + non-destructive remedies
            attr_ws = tmp / "attr_ws"
            attr_mem = attr_ws / ".serena" / "memories"
            attr_mem.mkdir(parents=True)
            global_doc = Path(env["SERENA_HOME"]) / "memories" / "global" / "rule_base.md"
            global_doc.write_text("# Global Rule\n", encoding="utf-8")
            (attr_mem / "00-local.md").write_text(
                "# Local\nRef `mem:global/rule_base` and tilde example:\n~~~md~example\n`mem:not_broken_in_tilde`\n~~~\n",
                encoding="utf-8",
            )

            run_hook({"hookEventName": "SessionStart", "conversationId": "cid-conc", "workspacePaths": [str(attr_ws)]})

            expected_6 = []
            for i in range(6):
                p_i = attr_mem / f"conc_{i}.md"
                expected_6.append(norm_path_key(p_i))

            def _worker(i: int) -> None:
                run_hook({
                    "hookEventName": "PostToolUse",
                    "conversationId": "cid-conc",
                    "workspacePaths": [str(attr_ws)],
                    "stepIdx": i + 1,
                    "toolCall": {"id": f"tc-{i}", "name": "write_file", "args": {"Path": str(attr_mem / f"conc_{i}.md")}},
                })

            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(_worker, range(6)))

            saved_conc = json.loads((Path(env["PLUGIN_DATA"]) / "sessions" / "cid-conc.json").read_text(encoding="utf-8"))
            _assert(set(expected_6).issubset(set(saved_conc["confirmed_paths"])), f"Lost concurrent paths: {saved_conc['confirmed_paths']}")

            # Delete global/rule_base.md and record deletion -> surviving 00-local.md must report broken global ref!
            global_doc.unlink()
            run_hook({
                "hookEventName": "PostToolUse",
                "conversationId": "cid-conc",
                "workspacePaths": [str(attr_ws)],
                "stepIdx": 10,
                "toolCall": {"id": "tc-del", "name": "write_file", "args": {"Path": str(global_doc)}},
            })
            stop_gdel = run_hook({
                "hookEventName": "Stop",
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
                "conversationId": "cid-conc",
                "workspacePaths": [str(attr_ws)],
            })
            _assert(stop_gdel.get("decision") == "continue" and "global/rule_base" in stop_gdel["reason"], f"Missed global broken ref: {stop_gdel}")
            _assert("请删除" not in stop_gdel["reason"] and "移除该新建文件" not in stop_gdel["reason"], "Must never instruct file deletion!")
            print("[PASS 6/9] 6 并发状态零丢失、删除 global 触发项目断链复查与非破坏性提示词校验通过")

            # 7. Partial EOF JSONL line -> scan_complete=False
            partial_log = tmp / "partial_transcript.jsonl"
            partial_log.write_bytes(b'{"step_index":1}\n{"step_')  # 17 complete + 8 partial = 25 bytes
            scan_part = _scan_transcript(partial_log, "compact", {}, time.monotonic() + 3.0)
            _assert(scan_part["checked_offset"] == 17 and scan_part["scan_complete"] is False, f"Partial EOF must report scan_complete=False: {scan_part}")
            print("[PASS 7/9] 半行尾随字节 (17/25B) 精确返回 scan_complete=False 校验通过")

            # 8. Registry sync: zero-secret YAML error, CRLF byte-exact backup, zero-write preview, revoked trust respected
            secret_canary = "UltraSecretAuthTokenNeverEcho987654"
            bad_cfg = tmp / "bad_serena_config.yml"
            bad_cfg.write_text(
                f"auth_secret: '{secret_canary}'\n"
                "projects: []\n"
                "projects: ['dup']\n"
                "trusted_project_path_patterns: []\n",
                encoding="utf-8",
            )
            os.environ["SERENA_HOME"] = str(tmp)
            bad_cfg_std = tmp / "serena_config.yml"
            bad_cfg.replace(bad_cfg_std)

            err_proc = _run_mem_cli(["sync-registry"], env={**env, "SERENA_HOME": str(tmp)})
            _assert(err_proc.returncode == 1, "Duplicate YAML key must fail")
            _assert(secret_canary not in err_proc.stdout and secret_canary not in err_proc.stderr, "YAML error leaked auth_secret!")
            _assert(not (tmp / "serena_config.yml.lock").exists(), "Preview mode must not create .lock file on disk!")

            valid_proj = tmp / "valid_proj"
            (valid_proj / ".serena").mkdir(parents=True)
            (valid_proj / ".serena" / "project.yml").write_text("project_name: vp\n", encoding="utf-8")

            crlf_bytes = (
                f"# CRLF header\r\n"
                f"auth_secret: '{secret_canary}'\r\n"
                f"trusted_project_path_patterns: []\r\n"
                f"projects:\r\n"
                f"- {json.dumps(str(tmp / 'nonexistent_stale_999'))}\r\n"
                f"- {json.dumps(str(valid_proj))}\r\n"
            ).encode("utf-8")
            bad_cfg_std.write_bytes(crlf_bytes)

            # Preview creates zero files
            prev_res = sync_serena_registry(apply=False, config_path=bad_cfg_std)
            _assert(prev_res["changed"] is True and not (tmp / "serena_config.yml.lock").exists(), "Preview created lock file!")

            # Apply without --seed-defaults MUST keep trusted_project_path_patterns == [] (never re-adding revoked trust!)
            app_res = sync_serena_registry(apply=True, seed_defaults=False, config_path=bad_cfg_std)
            _assert(app_res["applied"] is True and app_res["trusted_patterns"] == [], f"Revoked trust re-added: {app_res}")
            bak_file = Path(str(app_res["backup_path"]))
            _assert(bak_file.read_bytes() == crlf_bytes, "Backup did not preserve exact CRLF bytes!")
            _assert(b"\r\n" in bad_cfg_std.read_bytes(), "Updated config lost CRLF line endings!")
            parsed_ok = YAML(typ="safe").load(bad_cfg_std.read_text(encoding="utf-8"))
            _assert(parsed_ok["auth_secret"] == secret_canary, "auth_secret altered!")
            print("[PASS 8/9] 配置异常零原值泄露、预览零落盘、备份逐字节 CRLF 保真与不恢复已撤信任通过")

            # 9. Round-3 exact counterexamples: CRLF word-by-word card redaction, ReusedAnchorWarning, 270KB CHECKPOINT, USER_CANCELED version isolation
            crlf_ws = tmp / "crlf_ws"
            crlf_mem = crlf_ws / ".serena" / "memories"
            crlf_mem.mkdir(parents=True)
            (crlf_mem / "00-crlf.md").write_bytes(
                b"# CRLF Card Test\r\npassphrase: alphaWordSecret betaWordSecret gammaWordSecret\r\n"
            )
            crlf_card = render_memory_card([crlf_ws])
            for pw_tok in ("alphaWordSecret", "betaWordSecret", "gammaWordSecret"):
                _assert(pw_tok not in crlf_card, f"CRLF multi-word passphrase leaked token {pw_tok!r} into card:\n{crlf_card}")

            # Reused YAML anchor warning must NOT leak anchor value to stderr
            anchor_canary = "AnchorCanaryNeverPrintToStderr321"
            bad_cfg_std.write_text(
                f"a: &dup '{anchor_canary}'\n"
                f"b: &dup '{anchor_canary}_2'\n"
                "projects: []\n"
                "trusted_project_path_patterns: []\n",
                encoding="utf-8",
            )
            anc_proc = _run_mem_cli(["sync-registry"], env={**env, "SERENA_HOME": str(tmp)})
            _assert(anc_proc.returncode == 1, "Reused YAML anchor must be rejected")
            _assert(anchor_canary not in anc_proc.stdout and anchor_canary not in anc_proc.stderr, "ReusedAnchorWarning leaked value!")

            # Oversized (>256 KiB) CHECKPOINT JSONL line must still be recognized
            big_cp_log = tmp / "big_cp.jsonl"
            big_cp_rec = json.dumps({
                "step_index": 99,
                "type": "CHECKPOINT",
                "created_at": "2026-11-30T05:00:00Z",
                "huge_summary": "Z" * 270_000,
            }) + "\n"
            big_cp_log.write_text(big_cp_rec, encoding="utf-8")
            sc_big = _scan_transcript(big_cp_log, "compact", {}, time.monotonic() + 3.0)
            _assert(sc_big["latest_cp_step"] == 99 and sc_big["scan_complete"] is True, f"Missed >256KB CHECKPOINT: {sc_big}")

            # Canceled turn must clear confirmed_paths/versions so next turn external edit is NOT falsely attributed
            canc_file = crlf_mem / "01-cancel.md"
            canc_file.write_text("# V1\n", encoding="utf-8")
            run_hook({"hookEventName": "SessionStart", "conversationId": "cid-canc", "workspacePaths": [str(crlf_ws)]})
            canc_file.write_text("# V2\n", encoding="utf-8")
            run_hook({
                "hookEventName": "PostToolUse",
                "conversationId": "cid-canc",
                "workspacePaths": [str(crlf_ws)],
                "stepIdx": 1,
                "toolCall": {"id": "tc-c1", "name": "write_file", "args": {"Path": str(canc_file)}},
            })
            run_hook({
                "hookEventName": "Stop",
                "terminationReason": "USER_CANCELED",
                "continuationActive": False,
                "conversationId": "cid-canc",
                "workspacePaths": [str(crlf_ws)],
            })
            # External writer changes file to V3 with a secret in next turn where cid-canc did zero writes
            canc_file.write_text("# V3\nAPI_KEY=sk-proj-ExternalDirtyWriteAfterCancel123456\n", encoding="utf-8")
            stop_after_cancel = run_hook({
                "hookEventName": "Stop",
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
                "conversationId": "cid-canc",
                "workspacePaths": [str(crlf_ws)],
            })
            _assert(stop_after_cancel == {}, f"Stale canceled path falsely blamed on V3: {stop_after_cancel}")
            print("[PASS 9/9] CRLF 多词口令逐词遮盖、YAML锚点警告零泄密、>256KB检查点与取消回合版本隔离通过")

        finally:
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    print("ALL_SERENA_KIT_V2_SEAL_SELFTESTS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
