#!/usr/bin/env python3
"""Cross-platform installer, verifier, and uninstaller for Mindgate (serena-kit)."""

from __future__ import annotations

import argparse
import json
import locale
import os
from pathlib import Path
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent
TEMPLATE_DIR = REPO_ROOT / "plugin"
DEFAULT_TARGET_DIR = Path.home() / ".gemini" / "config" / "plugins" / "serena-kit"


def _is_windows_store_stub(path: Path) -> bool:
    return "windowsapps" in str(path).lower()


def _python_has_deps(py_bin: Path) -> bool:
    if not py_bin.is_file() or _is_windows_store_stub(py_bin):
        return False
    try:
        r = subprocess.run(
            [str(py_bin), "-I", "-c", "import filelock, ruamel.yaml; print('OK')"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        return r.returncode == 0 and "OK" in r.stdout
    except OSError:
        return False


def discover_serena_python(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if _python_has_deps(p):
            return p
        raise RuntimeError(f"Specified Python is missing `ruamel.yaml` or `filelock`: {p}")

    candidates: list[Path] = []
    home = Path.home()
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "")
        localappdata = os.environ.get("LOCALAPPDATA", "")
        if appdata:
            candidates.append(Path(appdata) / "uv" / "tools" / "serena-agent" / "Scripts" / "python.exe")
        if localappdata:
            candidates.append(Path(localappdata) / "uv" / "tools" / "serena-agent" / "Scripts" / "python.exe")
        candidates.append(home / "AppData" / "Roaming" / "uv" / "tools" / "serena-agent" / "Scripts" / "python.exe")
    else:
        xdg_data = os.environ.get("XDG_DATA_HOME", "")
        if xdg_data:
            candidates.append(Path(xdg_data) / "uv" / "tools" / "serena-agent" / "bin" / "python")
        candidates.append(home / ".local" / "share" / "uv" / "tools" / "serena-agent" / "bin" / "python")
        candidates.append(home / "Library" / "Application Support" / "uv" / "tools" / "serena-agent" / "bin" / "python")

    candidates.append(Path(sys.executable))
    for cand in candidates:
        if _python_has_deps(cand):
            return cand.resolve()

    raise RuntimeError(
        "Could not locate a Python runtime with `ruamel.yaml` and `filelock`.\n"
        "Install Serena first via uv:\n"
        '  uv tool install "git+https://github.com/oraios/serena"\n'
        "Or pass `--python-bin <path>` explicitly."
    )


def discover_serena_bin(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if p.is_file():
            return p
        raise RuntimeError(f"Specified serena binary not found: {p}")

    exe_name = "serena.exe" if os.name == "nt" else "serena"
    which_hit = shutil.which(exe_name) or shutil.which("serena")
    if which_hit and Path(which_hit).is_file():
        return Path(which_hit).resolve()

    home = Path.home()
    candidates = [
        home / ".local" / "bin" / exe_name,
    ]
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            candidates.append(Path(appdata) / "uv" / "tools" / "serena-agent" / "Scripts" / exe_name)
    else:
        candidates.append(home / ".local" / "share" / "uv" / "tools" / "serena-agent" / "bin" / exe_name)

    for cand in candidates:
        if cand.is_file():
            return cand.resolve()

    raise RuntimeError(
        "Could not locate `serena` executable.\n"
        "Install Serena first via uv:\n"
        '  uv tool install "git+https://github.com/oraios/serena"\n'
        "Or pass `--serena-bin <path>` explicitly."
    )


def _needs_shell_quoting(path_str: str) -> bool:
    return any(ch in path_str for ch in (" ", "\t", "&", "(", ")", "^", ";", "'", '"'))


def _build_hook_command(py_bin: Path, target_dir: Path) -> str:
    py_str = str(py_bin)
    if os.name == "nt":
        if _needs_shell_quoting(py_str):
            # Generate space-safe shim inside plugin scripts/ so hooks.json stays quote-free for cmd /s /c
            shim = target_dir / "scripts" / "run_hook.cmd"
            shim.write_text(f'@echo off\r\n"{py_str}" -X utf8 "%~dp0serena_hook.py"\r\n', encoding="utf-8")
            return r"scripts\run_hook.cmd"
        return f"{py_str} -X utf8 scripts/serena_hook.py"

    if _needs_shell_quoting(py_str):
        shim = target_dir / "scripts" / "run_hook.sh"
        shim.write_text(
            f'#!/usr/bin/env sh\nexec "{py_str}" -X utf8 "$(dirname "$0")/serena_hook.py"\n',
            encoding="utf-8",
        )
        shim.chmod(0o755)
        return "./scripts/run_hook.sh"
    return f"{py_str} -X utf8 scripts/serena_hook.py"


def _build_mem_cli_display(py_bin: Path, target_dir: Path) -> str:
    py_s = f'"{py_bin}"' if _needs_shell_quoting(str(py_bin)) else str(py_bin)
    mem_p = target_dir / "scripts" / "serena_mem.py"
    mem_s = f'"{mem_p}"' if _needs_shell_quoting(str(mem_p)) else str(mem_p)
    return f"{py_s} {mem_s}"


def _prefer_zh(lang_arg: str) -> bool:
    if lang_arg == "zh":
        return True
    if lang_arg == "en":
        return False
    env_lang = (os.environ.get("LC_ALL") or os.environ.get("LANG") or "").lower()
    if env_lang.startswith("zh"):
        return True
    try:
        sys_loc = (locale.getlocale()[0] or "").lower()
        return sys_loc.startswith("zh") or "chinese" in sys_loc
    except Exception:
        return False


def install_plugin(args: argparse.Namespace) -> int:
    target_dir = Path(args.target_dir).expanduser().resolve()
    py_bin = discover_serena_python(args.python_bin)
    serena_bin = discover_serena_bin(args.serena_bin)

    if args.check:
        print(f"[CHECK OK] Python runtime : {py_bin}")
        print(f"[CHECK OK] Serena binary  : {serena_bin}")
        print(f"[CHECK OK] Target plugin  : {target_dir}")
        return 0

    (target_dir / "assets").mkdir(parents=True, exist_ok=True)
    (target_dir / "rules").mkdir(parents=True, exist_ok=True)
    (target_dir / "skills" / "serena-kit").mkdir(parents=True, exist_ok=True)
    (target_dir / "scripts").mkdir(parents=True, exist_ok=True)

    # Copy static assets & scripts
    shutil.copy2(TEMPLATE_DIR / "assets" / "logo.svg", target_dir / "assets" / "logo.svg")
    shutil.copy2(TEMPLATE_DIR / "context.yml", target_dir / "context.yml")
    shutil.copy2(TEMPLATE_DIR / "context.readonly.yml", target_dir / "context.readonly.yml")
    for script_name in ("serena_mem.py", "serena_hook.py", "selftest.py"):
        shutil.copy2(TEMPLATE_DIR / "scripts" / script_name, target_dir / "scripts" / script_name)

    use_zh = _prefer_zh(args.lang)
    manifest = json.loads((TEMPLATE_DIR / "plugin.json").read_text(encoding="utf-8"))
    if use_zh:
        manifest["displayName"] = "Mindgate · Serena 代码与记忆套件"
        manifest["description"] = (
            "双引擎代码与项目记忆套件（v2.0）：开窗与压缩自动注入记忆目录、"
            "零 LSP 极速记忆管家与防泄密守门员、按需启用 Serena LSP 符号导航与跨文件安全重构。"
        )
    (target_dir / "plugin.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    hook_cmd = _build_hook_command(py_bin, target_dir)
    hooks_obj = json.loads((TEMPLATE_DIR / "hooks.template.json").read_text(encoding="utf-8"))
    grp = hooks_obj["serena-memory-lifecycle"]
    grp["SessionStart"][0]["command"] = hook_cmd
    grp["PreInvocation"][0]["command"] = hook_cmd
    grp["PostToolUse"][0]["hooks"][0]["command"] = hook_cmd
    grp["Stop"][0]["command"] = hook_cmd
    (target_dir / "hooks.json").write_text(json.dumps(hooks_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    mcp_obj = json.loads((TEMPLATE_DIR / "mcp_config.template.json").read_text(encoding="utf-8"))
    srv = mcp_obj["mcpServers"]["serena-kit"]
    srv["command"] = str(serena_bin)
    srv["args"] = [str(target_dir / "context.yml") if a == "{{CONTEXT_YML}}" else a for a in srv["args"]]
    (target_dir / "mcp_config.json").write_text(json.dumps(mcp_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    mem_cli_cmd = _build_mem_cli_display(py_bin, target_dir)
    rules_txt = (TEMPLATE_DIR / "rules" / "AGENTS.template.md").read_text(encoding="utf-8").replace("{{MEM_CLI_CMD}}", mem_cli_cmd)
    skill_txt = (TEMPLATE_DIR / "skills" / "serena-kit" / "SKILL.template.md").read_text(encoding="utf-8").replace("{{MEM_CLI_CMD}}", mem_cli_cmd)
    (target_dir / "rules" / "AGENTS.md").write_text(rules_txt, encoding="utf-8")
    (target_dir / "skills" / "serena-kit" / "SKILL.md").write_text(skill_txt, encoding="utf-8")

    readme_src = REPO_ROOT / ("README.zh-CN.md" if use_zh and (REPO_ROOT / "README.zh-CN.md").exists() else "README.md")
    if readme_src.exists():
        shutil.copy2(readme_src, target_dir / "README.md")

    print(f"[INSTALLED] serena-kit v2.0.0 -> {target_dir}")
    print(f"            Python runtime : {py_bin}")
    print(f"            Serena binary  : {serena_bin}")

    if not args.skip_selftest:
        print("[VERIFYING] Running 9-stage hermetic self-test suite...")
        res = subprocess.run([str(py_bin), "-X", "utf8", str(target_dir / "scripts" / "selftest.py")], check=False)
        if res.returncode != 0:
            print("[ERROR] Self-test suite failed!", file=sys.stderr)
            return res.returncode
    print("[SUCCESS] Ready! Toggle or inspect in Antigravity -> Customizations -> Plugins -> serena-kit.")
    return 0


def uninstall_plugin(target_raw: str) -> int:
    target_dir = Path(target_raw).expanduser().resolve()
    if not target_dir.exists():
        print(f"[INFO] Nothing to uninstall ({target_dir} does not exist).")
        return 0
    shutil.rmtree(target_dir)
    print(f"[UNINSTALLED] Removed {target_dir}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Install or manage Mindgate (serena-kit)")
    p.add_argument("--target-dir", default=str(DEFAULT_TARGET_DIR), help="Plugin install path")
    p.add_argument("--python-bin", help="Explicit Python interpreter with ruamel.yaml & filelock")
    p.add_argument("--serena-bin", help="Explicit serena executable path")
    p.add_argument("--lang", choices=("auto", "en", "zh"), default="auto", help="Display language preference")
    p.add_argument("--check", action="store_true", help="Check prerequisites without modifying files")
    p.add_argument("--skip-selftest", action="store_true", help="Skip post-install selftest")
    p.add_argument("--uninstall", action="store_true", help="Remove installed plugin directory")
    args = p.parse_args()

    if args.uninstall:
        return uninstall_plugin(args.target_dir)
    try:
        return install_plugin(args)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
