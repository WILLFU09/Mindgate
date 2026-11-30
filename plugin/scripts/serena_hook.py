#!/usr/bin/env python3
"""Four-event Antigravity lifecycle hook for serena-kit v2.0 (SessionStart / PreInvocation / PostToolUse / Stop)."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from serena_mem import (  # noqa: E402
    MAX_AUDIT_FILE_BYTES,
    MAX_CARD_BYTES,
    _atomic_replace_with_retry,
    _write_exclusive_temp,
    check_mem_references,
    discover_project_roots,
    enumerate_memory_files_detailed,
    file_content_digest,
    find_secret_spans,
    get_serena_home,
    is_link_or_reparse,
    is_regular_nosym,
    is_safe_abs_path,
    load_memory_policy,
    memory_rel_name,
    norm_path_key,
    read_full_verified_utf8,
    render_memory_card,
    sanitize_display_token,
    scan_memory_text,
    snapshot_memories,
    verify_no_reparse_chain,
)

STATE_SCHEMA_VERSION = 4
MAX_JSONL_LINE_BYTES = 262_144
MAX_STREAM_DIGEST_BYTES = 64 * 1024 * 1024
SESSION_TTL_SECONDS = 14 * 86400
STEP_RE = re.compile(rb'(?<!\\)"step_index"\s*:\s*(-?\d+)')
CREATED_AT_RE = re.compile(rb'"created_at"\s*:\s*"([^"]{1,64})"')
TYPE_CP_RE = re.compile(rb'"type"\s*:\s*"CHECKPOINT"')
SAFE_CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")

DIRECT_FILE_TOOLS = frozenset({
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
})
PATH_ARG_KEYS = ("Path", "path", "TargetFile", "target_file", "AbsolutePath", "FilePath", "file_path")
READONLY_MCP_TOOLS = frozenset({
    "initial_instructions",
    "list_memories",
    "read_memory",
    "get_symbols_overview",
    "find_symbol",
    "find_referencing_symbols",
    "get_current_config",
    "check_onboarding_performed",
})


def _strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _safe_cid(raw: object) -> str:
    if isinstance(raw, str) and SAFE_CID_RE.fullmatch(raw.strip()):
        return raw.strip()
    return ""


def _plugin_data_dir() -> Path | None:
    env_pd = os.environ.get("PLUGIN_DATA", "").strip()
    base = Path(env_pd) if (env_pd and is_safe_abs_path(env_pd)) else (
        Path.home() / ".gemini" / "antigravity" / "plugin_data" / "serena-kit"
    )
    if not is_safe_abs_path(str(base)):
        return None
    anc = Path(os.path.abspath(str(base)))
    while True:
        if is_link_or_reparse(anc):
            return None
        if anc.parent == anc:
            break
        anc = anc.parent
    return Path(os.path.abspath(str(base)))


def _sessions_dir(create: bool = True) -> Path | None:
    pd = _plugin_data_dir()
    if pd is None:
        return None
    sess = pd / "sessions"
    if not sess.exists():
        if not create:
            return None
        try:
            pd.mkdir(parents=True, exist_ok=True)
            if not verify_no_reparse_chain(pd):
                return None
            sess.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None
    if not verify_no_reparse_chain(pd, sess):
        return None
    return sess


@contextmanager
def _session_lock(sess_dir: Path, cid: str):
    """Acquire per-conversation FileLock safely without double-yielding on body exceptions."""
    lock_file = sess_dir / f"{cid}.lock"
    try:
        from filelock import FileLock

        lock = FileLock(str(lock_file), timeout=2.5)
        lock.acquire()
    except Exception:
        yield False
        return
    try:
        yield True
    finally:
        try:
            lock.release()
        except Exception:
            pass


def _default_state() -> dict[str, object]:
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "session_started_at": None,
        "updated_at": time.time(),
        "baseline_ready": False,
        "fork_cp_aligned": False,
        "startup_card_pending": False,
        "done_cp_token": None,
        "checked_log_key": "",
        "checked_log_kind": "",
        "checked_dev": 0,
        "checked_ino": 0,
        "checked_offset": 0,
        "checked_digest": "",
        "latest_cp_token": None,
        "latest_cp_step": None,
        "latest_cp_epoch": None,
        "max_step": -1,
        "confirmed_paths": [],
        "confirmed_versions": {},
        "confirmed_events": [],
        "opaque_mutation_in_turn": False,
        "baseline_files": {},
        "alerted_digests": {},
        "alerted_broken_refs": {},
    }


def _validate_state_dict(raw: object) -> dict[str, object] | None:
    if not isinstance(raw, dict) or raw.get("schema_version") != STATE_SCHEMA_VERSION:
        return None
    for int_key in ("checked_dev", "checked_ino", "checked_offset", "max_step"):
        if not _strict_int(raw.get(int_key, 0)):
            return None
    for str_key in ("checked_log_key", "checked_log_kind", "checked_digest"):
        if not isinstance(raw.get(str_key, ""), str):
            return None
    for bool_key in ("baseline_ready", "fork_cp_aligned", "startup_card_pending", "opaque_mutation_in_turn"):
        if not isinstance(raw.get(bool_key, False), bool):
            return None

    bf = raw.get("baseline_files")
    if not isinstance(bf, dict):
        return None
    for k, v in bf.items():
        if not isinstance(k, str) or not isinstance(v, dict) or not isinstance(v.get("digest"), str):
            return None
        if not isinstance(v.get("root"), str) or not isinstance(v.get("rel"), str):
            return None

    for map_key in ("alerted_digests", "alerted_broken_refs", "confirmed_versions"):
        mp = raw.get(map_key, {} if map_key == "confirmed_versions" else None)
        if not isinstance(mp, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in mp.items()):
            return None

    cp = raw.get("confirmed_paths")
    if not isinstance(cp, list) or any(not isinstance(x, str) for x in cp):
        return None

    ce = raw.get("confirmed_events", [])
    if not isinstance(ce, list) or any(not isinstance(x, dict) for x in ce):
        return None

    merged = _default_state()
    merged.update(raw)
    return merged


def _load_state(sess_dir: Path, cid: str) -> tuple[dict[str, object], str]:
    """Return (state, status: 'fresh' | 'ok' | 'corrupt' | 'io_error')."""
    s_path = sess_dir / f"{cid}.json"
    if not s_path.exists():
        return _default_state(), "fresh"
    if not is_regular_nosym(s_path, trusted_root=sess_dir):
        return _default_state(), "io_error"
    try:
        parsed = json.loads(s_path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return _default_state(), "io_error"
    except Exception:
        return _default_state(), "corrupt"

    valid = _validate_state_dict(parsed)
    if valid is None:
        return _default_state(), "corrupt"
    return valid, "ok"


def _save_state(sess_dir: Path, cid: str, state: dict[str, object], prev_serialized: str | None = None) -> bool:
    s_path = sess_dir / f"{cid}.json"
    if not verify_no_reparse_chain(sess_dir, s_path):
        return False
    comparable = dict(state)
    comparable.pop("updated_at", None)
    if prev_serialized is not None:
        try:
            prev_obj = json.loads(prev_serialized)
            if isinstance(prev_obj, dict):
                prev_obj.pop("updated_at", None)
                if prev_obj == comparable:
                    return True
        except Exception:
            pass

    state["updated_at"] = round(time.time(), 3)
    serialized = json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    tmp: Path | None = None
    try:
        tmp = _write_exclusive_temp(sess_dir, f"{cid}.json", serialized)
        _atomic_replace_with_retry(tmp, s_path)
        return True
    except OSError:
        return False
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def _prune_old_session_files(sess_dir: Path, active_cid: str) -> None:
    """Lock-aware opportunistic GC of expired session files (>14 days old)."""
    cutoff = time.time() - SESSION_TTL_SECONDS
    removed = 0
    try:
        from filelock import FileLock, Timeout
    except ImportError:
        return

    try:
        for entry in sess_dir.iterdir():
            if removed >= 4:
                break
            if not entry.name.endswith(".json") or is_link_or_reparse(entry):
                continue
            cand_cid = entry.name[:-5]
            if cand_cid == active_cid or not SAFE_CID_RE.fullmatch(cand_cid):
                continue
            try:
                if entry.stat().st_mtime >= cutoff:
                    continue
                lock = FileLock(str(sess_dir / f"{cand_cid}.lock"), timeout=0.01)
                with lock:
                    if entry.exists() and entry.stat().st_mtime < cutoff:
                        entry.unlink(missing_ok=True)
                        removed += 1
            except (Timeout, OSError):
                continue
    except OSError:
        return


def _extract_workspace_candidates(payload: dict) -> list[str]:
    out: list[str] = []
    ws = payload.get("workspacePaths")
    if isinstance(ws, list):
        out.extend(x for x in ws if isinstance(x, str))
    elif isinstance(ws, str):
        out.append(ws)
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd not in out:
        out.append(cwd)
    return out


def _resolve_transcript_info(payload: dict) -> tuple[Path | None, str, str]:
    raw_tp = payload.get("transcriptPath")
    raw_art = payload.get("artifactDirectoryPath")
    cid = _safe_cid(payload.get("conversationId"))

    if isinstance(raw_tp, str) and is_safe_abs_path(raw_tp):
        tp = Path(os.path.abspath(raw_tp))
        logs_dir = tp.parent
        compact = logs_dir / "transcript.jsonl"
        if not cid and logs_dir.name == "logs" and logs_dir.parent.name == ".system_generated":
            cid = _safe_cid(logs_dir.parent.parent.name)
        if is_regular_nosym(compact):
            return compact, "compact", cid
        if is_regular_nosym(tp):
            kind = "compact" if tp.name == "transcript.jsonl" else "full"
            return tp, kind, cid

    if isinstance(raw_art, str) and is_safe_abs_path(raw_art):
        art = Path(os.path.abspath(raw_art))
        if not cid:
            cid = _safe_cid(art.name)
        compact = art / ".system_generated" / "logs" / "transcript.jsonl"
        if is_regular_nosym(compact):
            return compact, "compact", cid
        full = art / ".system_generated" / "logs" / "transcript_full.jsonl"
        if is_regular_nosym(full):
            return full, "full", cid

    return None, "", cid


def _parse_iso_epoch(raw_ts: object) -> float | None:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    s = raw_ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def _cp_uid(step: int, created_at: object) -> str:
    cat = created_at if isinstance(created_at, str) else ""
    return hashlib.blake2s(f"{step}|{cat}".encode("utf-8"), digest_size=6).hexdigest()


def _stream_prefix_digest(f, offset: int, deadline: float) -> str:
    """Full byte-exact blake2s digest over [0, offset) up to 64 MiB (zero sampling blind spots)."""
    if offset <= 0 or offset > MAX_STREAM_DIGEST_BYTES:
        return ""
    h = hashlib.blake2s(digest_size=12)
    h.update(f"len={offset}|".encode("ascii"))
    f.seek(0)
    rem = offset
    last_byte = b""
    chunks = 0
    while rem > 0:
        if (chunks & 31) == 0 and time.monotonic() > deadline:
            return ""
        chunk = f.read(min(65536, rem))
        if not chunk:
            return ""
        h.update(chunk)
        last_byte = chunk[-1:]
        rem -= len(chunk)
        chunks += 1
    if rem != 0 or last_byte != b"\n":
        return ""
    return h.hexdigest()


def _read_bounded_jsonl_line(f, file_size: int, deadline: float) -> tuple[bytes, int, bool]:
    """Read one JSONL line bounded in RAM, respecting deadline during oversized line drains."""
    chunk = f.readline(MAX_JSONL_LINE_BYTES)
    if not chunk:
        return b"", 0, False
    if chunk.endswith(b"\n"):
        return chunk, len(chunk), True

    consumed = len(chunk)
    if f.tell() >= file_size:
        return b"", 0, False

    step_match = STEP_RE.search(chunk)
    cp_match = TYPE_CP_RE.search(chunk)
    cat_match = CREATED_AT_RE.search(chunk)
    tail_carry = chunk[-128:]
    iters = 0
    while True:
        if (iters & 15) == 0 and time.monotonic() > deadline:
            return b"", 0, False
        iters += 1
        more = f.readline(65536)
        if not more:
            return b"", 0, False
        consumed += len(more)
        window = tail_carry + more[:256]
        if step_match is None:
            step_match = STEP_RE.search(window) or STEP_RE.search(more)
        if cp_match is None:
            cp_match = TYPE_CP_RE.search(window) or TYPE_CP_RE.search(more)
        if cat_match is None:
            cat_match = CREATED_AT_RE.search(window) or CREATED_AT_RE.search(more)
        tail_carry = more[-128:]
        if more.endswith(b"\n"):
            if cp_match and step_match:
                cat_bytes = cat_match.group(1) if cat_match else b""
                stub = (
                    b'{"step_index":' + step_match.group(1)
                    + b',"type":"CHECKPOINT","created_at":"' + cat_bytes + b'"}\n'
                )
                return stub, consumed, True
            if step_match:
                stub = b'{"step_index":' + step_match.group(1) + b',"type":"OVERSIZED"}\n'
                return stub, consumed, True
            return b"{}\n", consumed, True
        if f.tell() >= file_size:
            return b"", 0, False


def _scan_transcript(t_path: Path, log_kind: str, state: dict[str, object], deadline: float) -> dict[str, object]:
    log_key = norm_path_key(t_path)
    with open(t_path, "rb") as f:
        st = os.fstat(f.fileno())
        c_off = state.get("checked_offset")
        c_dig = state.get("checked_digest")
        can_resume = (
            _strict_int(c_off)
            and c_off > 0
            and st.st_size >= c_off
            and st.st_ino > 0
            and state.get("checked_log_key") == log_key
            and state.get("checked_log_kind") == log_kind
            and state.get("checked_dev") == st.st_dev
            and state.get("checked_ino") == st.st_ino
            and isinstance(c_dig, str)
            and bool(c_dig)
            and _stream_prefix_digest(f, c_off, deadline) == c_dig
        )
        start = int(c_off) if can_resume else 0
        latest_tok = state.get("latest_cp_token") if can_resume else None
        latest_step = state.get("latest_cp_step") if can_resume else None
        latest_epoch = state.get("latest_cp_epoch") if can_resume else None
        max_step = int(state.get("max_step", -1)) if can_resume else -1

        f.seek(start)
        off = start
        lines = 0

        while True:
            if (lines & 63) == 0 and time.monotonic() > deadline:
                break
            pos_before = f.tell()
            line, consumed, complete = _read_bounded_jsonl_line(f, st.st_size, deadline)
            if not complete:
                f.seek(pos_before)
                break
            lines += 1
            off += consumed
            m = STEP_RE.search(line)
            if m:
                max_step = max(max_step, int(m.group(1)))
            if b'"CHECKPOINT"' in line:
                try:
                    rec = json.loads(line.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                if isinstance(rec, dict) and rec.get("type") == "CHECKPOINT":
                    si = rec.get("step_index")
                    if _strict_int(si):
                        max_step = max(max_step, int(si))
                        cat = rec.get("created_at")
                        uid = _cp_uid(int(si), cat)
                        latest_tok = f"{si}:{uid}"
                        latest_step = int(si)
                        latest_epoch = _parse_iso_epoch(cat)

        scan_complete = (off == st.st_size)
        dig = str(c_dig) if (can_resume and off == start) else _stream_prefix_digest(f, off, deadline)
        return {
            "checked_log_key": log_key,
            "checked_log_kind": log_kind,
            "checked_dev": st.st_dev,
            "checked_ino": st.st_ino,
            "checked_offset": off,
            "checked_digest": dig,
            "latest_cp_token": latest_tok,
            "latest_cp_step": latest_step,
            "latest_cp_epoch": latest_epoch,
            "max_step": max_step,
            "scan_complete": scan_complete,
        }


def _collect_all_snapshots(roots: list[Path], deadline: float) -> tuple[dict[str, dict[str, object]], bool]:
    combined: dict[str, dict[str, object]] = {}
    all_complete = True

    for r in roots:
        if time.monotonic() > deadline:
            return combined, False
        snap, comp = snapshot_memories(r, deadline=deadline)
        combined.update(snap)
        if not comp:
            all_complete = False

    s_home = get_serena_home()
    global_mem = s_home / "memories" / "global"
    if s_home.exists() and global_mem.exists():
        if not verify_no_reparse_chain(s_home, global_mem):
            all_complete = False
        else:
            files, enum_issues = enumerate_memory_files_detailed(
                global_mem, project_root=s_home, apply_ignore=False, max_files=None
            )
            if enum_issues:
                all_complete = False
            for f in files:
                if time.monotonic() > deadline:
                    all_complete = False
                    break
                try:
                    st = f.stat()
                    if st.st_size > MAX_AUDIT_FILE_BYTES:
                        all_complete = False
                        continue
                    resolved = f.resolve()
                    rel_raw = memory_rel_name(f, global_mem)
                    combined[norm_path_key(resolved)] = {
                        "root": str(global_mem.resolve()),
                        "rel": sanitize_display_token("global/" + rel_raw, "mem"),
                        "raw_rel": ("global/" + rel_raw) if not find_secret_spans(rel_raw) else "",
                        "mtime_ns": st.st_mtime_ns,
                        "size": st.st_size,
                        "digest": file_content_digest(f),
                    }
                except OSError:
                    all_complete = False
    return combined, all_complete


def _reconstruct_file_path(p_key: str, info: dict[str, object], roots: list[Path]) -> Path | None:
    root_str = str(info.get("root") or "")
    rel_str = str(info.get("raw_rel") or info.get("rel") or "")
    if is_safe_abs_path(root_str) and rel_str and not rel_str.startswith("<"):
        root_p = Path(root_str)
        if rel_str.lower().startswith("global/"):
            return root_p / f"{rel_str[7:]}.md"
        return root_p / ".serena" / "memories" / f"{rel_str}.md"

    # Fallback lookup by norm_path_key when filename had embedded secret redacted into `<mem:...>`
    for r in roots:
        files, _ = enumerate_memory_files_detailed(r / ".serena" / "memories", project_root=r, apply_ignore=False, max_files=None)
        for f in files:
            try:
                if norm_path_key(f.resolve()) == p_key:
                    return f
            except OSError:
                continue
    return None


def _is_memory_candidate_path(abs_path: str, roots: list[Path]) -> bool:
    nk = norm_path_key(abs_path)
    s_home = get_serena_home()
    glob_prefix = norm_path_key(s_home / "memories" / "global") + os.sep
    if nk.startswith(glob_prefix):
        return True
    for r in roots:
        mem_prefix = norm_path_key(r / ".serena" / "memories") + os.sep
        if nk.startswith(mem_prefix):
            return True
    return False


def _has_any_global_memories() -> bool:
    s_home = get_serena_home()
    g_dir = s_home / "memories" / "global"
    if not s_home.exists() or not g_dir.exists() or not verify_no_reparse_chain(s_home, g_dir):
        return False
    files, issues = enumerate_memory_files_detailed(g_dir, project_root=s_home, apply_ignore=False, max_files=1)
    return bool(files or issues)


def _has_usable_visible_memories(roots: list[Path]) -> tuple[bool, bool]:
    """Return (has_visible_files, any_policy_or_enum_error)."""
    has_files = False
    had_err = False
    for r in roots:
        _, _, policy_ok = load_memory_policy(r)
        if not policy_ok:
            had_err = True
            continue
        files, issues = enumerate_memory_files_detailed(
            r / ".serena" / "memories", project_root=r, apply_ignore=True, max_files=1
        )
        if issues and not any(x.startswith("file_cap_reached:") for x in issues):
            had_err = True
        if files:
            has_files = True
    return has_files, had_err


def _handle_session_start(payload: dict, deadline: float) -> dict:
    roots = discover_project_roots(_extract_workspace_candidates(payload))
    t_path, log_kind, cid = _resolve_transcript_info(payload)

    # Zero disk churn for empty ordinary directories when no global memories exist either
    if not roots and not _has_any_global_memories():
        return {}

    sess_dir = _sessions_dir(create=True) if cid else None
    if cid and sess_dir is not None:
        _prune_old_session_files(sess_dir, cid)
        with _session_lock(sess_dir, cid) as locked:
            if not locked:
                return {}
            state, _ = _load_state(sess_dir, cid)
            prev_raw = json.dumps(state, ensure_ascii=False, sort_keys=True)
            if not isinstance(state.get("session_started_at"), (int, float)):
                state["session_started_at"] = round(time.time(), 3)

            snap, snap_complete = _collect_all_snapshots(roots, deadline)
            if snap_complete:
                state["baseline_files"] = snap
                state["baseline_ready"] = True
            else:
                state["baseline_ready"] = False

            if t_path is not None and time.monotonic() < deadline:
                scan = _scan_transcript(t_path, log_kind, state, deadline)
                state.update({k: v for k, v in scan.items() if k != "scan_complete"})
                if scan["scan_complete"]:
                    state["fork_cp_aligned"] = True
                    if scan.get("latest_cp_token"):
                        state["done_cp_token"] = scan["latest_cp_token"]
                else:
                    state["fork_cp_aligned"] = False
            else:
                state["fork_cp_aligned"] = False

            if not roots:
                state["startup_card_pending"] = False
                _save_state(sess_dir, cid, state, prev_raw)
                return {}

            if time.monotonic() > deadline:
                state["startup_card_pending"] = True
                _save_state(sess_dir, cid, state, prev_raw)
                return {}

            card = render_memory_card(roots, max_bytes=MAX_CARD_BYTES, reason_tag="SESSION_START")
            has_vis, had_err = _has_usable_visible_memories(roots)
            state["startup_card_pending"] = bool(not card and (has_vis or had_err))
            _save_state(sess_dir, cid, state, prev_raw)
            return {"injectSteps": [{"systemMessage": {"systemMessage": card}}]} if card else {}

    if not roots or time.monotonic() > deadline:
        return {}
    card = render_memory_card(roots, max_bytes=MAX_CARD_BYTES, reason_tag="SESSION_START")
    return {"injectSteps": [{"systemMessage": {"systemMessage": card}}]} if card else {}


def _handle_pre_invocation(payload: dict, deadline: float) -> dict:
    roots = discover_project_roots(_extract_workspace_candidates(payload))
    t_path, log_kind, cid = _resolve_transcript_info(payload)

    if not roots or not cid:
        return {}

    sess_dir = _sessions_dir(create=True)
    if sess_dir is None:
        return {}

    with _session_lock(sess_dir, cid) as locked:
        if not locked:
            return {}
        state, status = _load_state(sess_dir, cid)
        prev_raw = json.dumps(state, ensure_ascii=False, sort_keys=True) if status == "ok" else None

        if not state.get("baseline_ready") and time.monotonic() < deadline:
            snap, snap_complete = _collect_all_snapshots(roots, deadline)
            if snap_complete:
                state["baseline_files"] = snap
                state["baseline_ready"] = True

        if state.get("startup_card_pending") and time.monotonic() < deadline:
            card = render_memory_card(roots, max_bytes=MAX_CARD_BYTES, reason_tag="SESSION_START_DEFERRED")
            has_vis, had_err = _has_usable_visible_memories(roots)
            if card or (not has_vis and not had_err):
                state["startup_card_pending"] = False
            if t_path is not None and time.monotonic() < deadline:
                scan = _scan_transcript(t_path, log_kind, state, deadline)
                state.update({k: v for k, v in scan.items() if k != "scan_complete"})
                if scan["scan_complete"]:
                    state["fork_cp_aligned"] = True
                    if scan.get("latest_cp_token"):
                        state["done_cp_token"] = scan["latest_cp_token"]
            _save_state(sess_dir, cid, state, prev_raw)
            return {"injectSteps": [{"systemMessage": {"systemMessage": card}}]} if card else {}

        if t_path is None:
            _save_state(sess_dir, cid, state, prev_raw)
            return {}

        scan = _scan_transcript(t_path, log_kind, state, deadline)
        state.update({k: v for k, v in scan.items() if k != "scan_complete"})
        scan_complete = bool(scan["scan_complete"])

        tok = scan.get("latest_cp_token")
        cp_step = scan.get("latest_cp_step")

        if not state.get("fork_cp_aligned"):
            if not scan_complete:
                _save_state(sess_dir, cid, state, prev_raw)
                return {}
            state["fork_cp_aligned"] = True
            if tok and _strict_int(cp_step):
                is_legacy_old = (status in ("fresh", "corrupt")) and (int(scan.get("max_step", -1)) - int(cp_step) > 16)
                sess_t0 = state.get("session_started_at")
                cp_epoch = scan.get("latest_cp_epoch")
                init_steps = payload.get("initialNumSteps")
                is_pre_session_fork = (
                    isinstance(sess_t0, (int, float))
                    and isinstance(cp_epoch, (int, float))
                    and cp_epoch < (float(sess_t0) - 1.0)
                ) or (
                    status == "ok"
                    and _strict_int(init_steps)
                    and int(init_steps) > int(cp_step)
                    and state.get("done_cp_token") is None
                )
                if is_legacy_old or is_pre_session_fork:
                    state["done_cp_token"] = tok
                    _save_state(sess_dir, cid, state, prev_raw)
                    return {}

        if not scan_complete or not tok or not _strict_int(cp_step) or tok == state.get("done_cp_token"):
            _save_state(sess_dir, cid, state, prev_raw)
            return {}

        if time.monotonic() > deadline:
            _save_state(sess_dir, cid, state, prev_raw)
            return {}

        card = render_memory_card(roots, max_bytes=MAX_CARD_BYTES, reason_tag=f"POST_COMPACT cp={cp_step}")
        if card:
            state["done_cp_token"] = tok
            _save_state(sess_dir, cid, state, prev_raw)
            return {"injectSteps": [{"systemMessage": {"systemMessage": card}}]}

        has_vis, had_err = _has_usable_visible_memories(roots)
        if not has_vis and not had_err:
            state["done_cp_token"] = tok
        _save_state(sess_dir, cid, state, prev_raw)
        return {}


def _handle_post_tool_use(payload: dict, deadline: float) -> dict:
    if payload.get("error"):
        return {}

    cid = _safe_cid(payload.get("conversationId"))
    if not cid:
        return {}
    tc = payload.get("toolCall")
    if not isinstance(tc, dict):
        return {}

    tname = str(tc.get("name") or "").strip()
    tid = sanitize_display_token(str(tc.get("id") or ""), "tc")
    step_idx = payload.get("stepIdx") if _strict_int(payload.get("stepIdx")) else -1
    targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    roots = discover_project_roots(_extract_workspace_candidates(payload))

    matched_direct: list[str] = []
    saw_opaque = False

    if tname in DIRECT_FILE_TOOLS:
        for pk in PATH_ARG_KEYS:
            pval = targs.get(pk)
            if isinstance(pval, str) and is_safe_abs_path(pval):
                abs_p = os.path.abspath(pval)
                if _is_memory_candidate_path(abs_p, roots) or ".serena" in abs_p.lower():
                    matched_direct.append(norm_path_key(abs_p))
        if not matched_direct:
            return {}
    elif tname in ("run_command", "serena_repl"):
        saw_opaque = True
    elif tname == "call_mcp_tool":
        sub_tool = str(targs.get("ToolName") or "").strip()
        if sub_tool in READONLY_MCP_TOOLS:
            return {}
        saw_opaque = True
    else:
        return {}

    sess_dir = _sessions_dir(create=True)
    if sess_dir is None or time.monotonic() > deadline:
        return {}

    with _session_lock(sess_dir, cid) as locked:
        if not locked:
            return {}
        state, status = _load_state(sess_dir, cid)
        prev_raw = json.dumps(state, ensure_ascii=False, sort_keys=True) if status == "ok" else None

        cur_paths = set(x for x in state.get("confirmed_paths", []) if isinstance(x, str))
        cur_vers = dict(state.get("confirmed_versions") or {})
        for nk in matched_direct:
            cur_paths.add(nk)
            # Bind exact post-tool content version (or __DELETED__ if file no longer exists)
            matched_ver = "__DELETED__"
            for pk in PATH_ARG_KEYS:
                pval = targs.get(pk)
                if isinstance(pval, str) and is_safe_abs_path(pval) and norm_path_key(os.path.abspath(pval)) == nk:
                    fp_now = Path(os.path.abspath(pval))
                    if fp_now.exists() and is_regular_nosym(fp_now):
                        try:
                            matched_ver = file_content_digest(fp_now)
                        except OSError:
                            matched_ver = "__UNREADABLE__"
                    break
            cur_vers[nk] = matched_ver

        state["confirmed_paths"] = sorted(cur_paths)
        state["confirmed_versions"] = cur_vers

        events = list(state.get("confirmed_events") or [])
        if len(events) < 64:
            events.append({"id": tid, "step": step_idx, "tool": tname, "paths": matched_direct})
        state["confirmed_events"] = events

        if saw_opaque:
            state["opaque_mutation_in_turn"] = True
        _save_state(sess_dir, cid, state, prev_raw)
    return {}


def _inspect_single_memory_file(
    fp: Path,
    owning_root: Path | None,
) -> tuple[str, str, list[dict[str, object]], list[dict[str, object]], str | None]:
    """Perform full uncapped security & reference check on one file.

    Returns (safe_rel, inspected_digest, sec_hits, ref_hits, incomplete_reason).
    """
    mem_dir = (owning_root / ".serena" / "memories") if owning_root is not None else fp.parent
    trusted_root = owning_root if owning_root is not None else mem_dir.parent.parent
    if not is_regular_nosym(fp, trusted_root=trusted_root):
        return sanitize_display_token(fp.name, "mem"), "", [], [], "unsafe_or_missing_file"
    try:
        rel_raw = memory_rel_name(fp, mem_dir)
        safe_rel = sanitize_display_token(rel_raw, "mem")
        txt, inspected_dig, complete = read_full_verified_utf8(fp, MAX_AUDIT_FILE_BYTES)
    except OSError:
        return sanitize_display_token(fp.name, "mem"), "", [], [], "io_read_error"

    if not complete:
        return safe_rel, inspected_dig, [], [], f"exceeds_audit_cap_{MAX_AUDIT_FILE_BYTES}B"

    sec_hits = list(scan_memory_text(txt))
    if find_secret_spans(rel_raw):
        sec_hits.insert(0, {"line": 0, "kind": "secret_in_filename", "preview": safe_rel})
    ref_hits = check_mem_references(txt, mem_dir, project_root=trusted_root)
    return safe_rel, inspected_dig, sec_hits, ref_hits, None


def _handle_stop(payload: dict, deadline: float) -> dict:
    term_reason = str(payload.get("terminationReason") or "")
    if payload.get("continuationActive"):
        return {}

    cid = _safe_cid(payload.get("conversationId"))
    if not cid:
        _, _, cid = _resolve_transcript_info(payload)

    # Clear unconsumed turn markers on canceled/aborted turns so stale paths never bleed into future turns!
    if term_reason != "NO_TOOL_CALL":
        if cid and term_reason in ("USER_CANCELED", "ERROR", "TERMINAL_CUSTOM_HOOK"):
            sess_dir_c = _sessions_dir(create=False)
            if sess_dir_c is not None:
                with _session_lock(sess_dir_c, cid) as locked_c:
                    if locked_c:
                        st_c, st_stat = _load_state(sess_dir_c, cid)
                        if st_stat == "ok":
                            prev_c = json.dumps(st_c, ensure_ascii=False, sort_keys=True)
                            st_c["confirmed_paths"] = []
                            st_c["confirmed_versions"] = {}
                            st_c["confirmed_events"] = []
                            st_c["opaque_mutation_in_turn"] = False
                            _save_state(sess_dir_c, cid, st_c, prev_c)
        return {}

    if not cid:
        return {}
    roots = discover_project_roots(_extract_workspace_candidates(payload))

    sess_dir = _sessions_dir(create=False)
    if sess_dir is None:
        return {}

    with _session_lock(sess_dir, cid) as locked:
        if not locked:
            return {}
        state, status = _load_state(sess_dir, cid)
        prev_raw = json.dumps(state, ensure_ascii=False, sort_keys=True) if status == "ok" else None

        confirmed_set = set(x for x in state.get("confirmed_paths", []) if isinstance(x, str))
        confirmed_vers: dict[str, str] = dict(state.get("confirmed_versions") or {})
        opaque_turn = bool(state.get("opaque_mutation_in_turn"))

        current, snap_complete = _collect_all_snapshots(roots, deadline)

        if status in ("fresh", "corrupt") or not state.get("baseline_ready"):
            if not confirmed_set and not opaque_turn:
                if snap_complete:
                    state["baseline_files"] = current
                    state["baseline_ready"] = True
                _save_state(sess_dir, cid, state, prev_raw)
                return {}
            baseline: dict[str, dict[str, object]] = {k: v for k, v in current.items() if k not in confirmed_set}
            state["baseline_ready"] = snap_complete
        else:
            baseline = dict(state.get("baseline_files") or {})

        alerted_digests: dict[str, str] = dict(state.get("alerted_digests") or {})
        alerted_refs: dict[str, str] = dict(state.get("alerted_broken_refs") or {})

        changed_keys = [
            k for k, info in current.items()
            if (baseline.get(k) or {}).get("digest") != info.get("digest")
        ]
        deleted_keys = [k for k in baseline if k not in current] if snap_complete else []

        # Also check any confirmed_set paths that exceeded 8MiB (excluded from `current`!)
        oversized_confirmed = [
            ck for ck in confirmed_set
            if ck not in current and ck not in deleted_keys and confirmed_vers.get(ck) not in (None, "__DELETED__")
        ]

        if not changed_keys and not deleted_keys and not oversized_confirmed:
            if snap_complete:
                state["confirmed_paths"] = []
                state["confirmed_versions"] = {}
                state["confirmed_events"] = []
                state["opaque_mutation_in_turn"] = False
            _save_state(sess_dir, cid, state, prev_raw)
            return {}

        if not confirmed_set and not opaque_turn:
            _save_state(sess_dir, cid, state, prev_raw)
            return {}

        s_home = get_serena_home()
        global_mem_prefix = norm_path_key(s_home / "memories" / "global") + os.sep
        issues: list[str] = []
        timed_out_mid_loop = not snap_complete

        for oc_key in oversized_confirmed:
            ver_tag = confirmed_vers.get(oc_key, "oversized")
            if alerted_digests.get(oc_key) != ver_tag:
                alerted_digests[oc_key] = ver_tag
                issues.append("- [未完成完整安检] 本轮写入的记忆文件超过 8 MiB 安全扫描上限或不可读，未纳入可信基线，请拆分文件。")

        for p_key in changed_keys:
            if time.monotonic() > deadline:
                timed_out_mid_loop = True
                break

            info = current[p_key]
            snap_dig = str(info.get("digest") or "")
            # Strict version-bound authorship: path AND content digest must match PostToolUse!
            proven_author = (p_key in confirmed_set) and (confirmed_vers.get(p_key) in (snap_dig, None))
            if not proven_author and not opaque_turn:
                continue

            owning_root = next(
                (r for r in roots if p_key.startswith(norm_path_key(r / ".serena" / "memories") + os.sep)),
                None,
            )
            fp = _reconstruct_file_path(p_key, info, roots)
            if fp is None:
                continue

            if p_key.startswith(global_mem_prefix):
                if alerted_digests.get(p_key) == snap_dig:
                    continue
                safe_rel = str(info.get("rel") or "global/unknown")
                if proven_author:
                    issues.append(
                        f"- [全局记忆变更复核] `{safe_rel}.md`：本轮直接写工具修改了 `global/` 全局记忆；若未获用户明确授权，请核对差异并恢复改动（严禁盲目删除原有全局文件）。"
                    )
                else:
                    issues.append(
                        f"- [全局记忆待核实变更] `{safe_rel}.md`：检测到全局记忆内容变化（来源未确认，可能由本轮命令或其他并发会话产生）；请先核实来源，切勿擅自删除或覆盖他人文件。"
                    )
                alerted_digests[p_key] = snap_dig
                continue

            safe_rel, inspected_dig, sec_hits, ref_hits, inc_err = _inspect_single_memory_file(fp, owning_root)
            proven_inspected = (p_key in confirmed_set) and (confirmed_vers.get(p_key) in (inspected_dig, None))

            if inc_err is not None:
                if proven_author and alerted_digests.get(p_key) != snap_dig:
                    alerted_digests[p_key] = snap_dig
                    issues.append(
                        f"- [未完成完整安检] `{safe_rel}.md` 无法完成全量扫描 ({inc_err})，请拆分或检查文件权限后再提交。"
                    )
                continue

            if sec_hits or ref_hits:
                if alerted_digests.get(p_key) != inspected_dig:
                    alerted_digests[p_key] = inspected_dig
                    src_tag = "" if proven_inspected else "（来源待核实：请先确认是否由本轮终端/REPL 命令产生，勿误改他人文件）"
                    for s in sec_hits[:4]:
                        issues.append(
                            f"- [疑似明文凭据] `{safe_rel}.md` 第 {s['line']} 行 ({s['kind']}): `{s['preview']}`{src_tag}"
                        )
                    for b in ref_hits[:4]:
                        issues.append(
                            f"- [失效引用断链] `{safe_rel}.md` 第 {b['line']} 行: `` `mem:{b['ref']}` `` ({b['reason']}){src_tag}"
                        )
            else:
                # Adopt ONLY the exact inspected_dig bytes actually audited AND proven authored in this turn!
                if proven_inspected:
                    verified_entry = dict(info)
                    verified_entry["digest"] = inspected_dig
                    baseline[p_key] = verified_entry
                    alerted_digests.pop(p_key, None)
                    alerted_refs.pop(p_key, None)

        # 2. Check surviving files when any project OR global memory was deleted
        if deleted_keys and not timed_out_mid_loop:
            affected_roots: list[Path] = []
            actionable_deletions: list[str] = []

            for dk in deleted_keys:
                if dk not in confirmed_set and not opaque_turn:
                    continue
                actionable_deletions.append(dk)
                if dk.startswith(global_mem_prefix):
                    for r in roots:
                        if r not in affected_roots:
                            affected_roots.append(r)
                else:
                    for r in roots:
                        if dk.startswith(norm_path_key(r / ".serena" / "memories") + os.sep) and r not in affected_roots:
                            affected_roots.append(r)

            for r in affected_roots:
                if time.monotonic() > deadline:
                    timed_out_mid_loop = True
                    break
                mem_dir = r / ".serena" / "memories"
                surv_files, surv_issues = enumerate_memory_files_detailed(
                    mem_dir, project_root=r, apply_ignore=False, max_files=None
                )
                if surv_issues:
                    timed_out_mid_loop = True
                    break
                for surv in surv_files:
                    if time.monotonic() > deadline:
                        timed_out_mid_loop = True
                        break
                    sk = norm_path_key(surv.resolve())
                    if sk in changed_keys:
                        continue
                    try:
                        txt, _, complete = read_full_verified_utf8(surv, MAX_AUDIT_FILE_BYTES)
                    except OSError:
                        timed_out_mid_loop = True
                        break
                    if not complete:
                        timed_out_mid_loop = True
                        break
                    ref_hits = check_mem_references(txt, mem_dir, project_root=r)
                    if ref_hits:
                        ref_sig = hashlib.blake2s(
                            json.dumps(ref_hits, sort_keys=True).encode("utf-8"), digest_size=8
                        ).hexdigest()
                        if alerted_refs.get(sk) != ref_sig:
                            alerted_refs[sk] = ref_sig
                            safe_rel = sanitize_display_token(memory_rel_name(surv, mem_dir), "mem")
                            for b in ref_hits[:4]:
                                issues.append(
                                    f"- [删除后遗留断链] `{safe_rel}.md` 第 {b['line']} 行仍引用不存在的目标: `` `mem:{b['ref']}` ``"
                                )
                    else:
                        alerted_refs.pop(sk, None)

            # Commit deletion removal from baseline ONLY after all surviving references were completely verified!
            if not timed_out_mid_loop:
                for dk in actionable_deletions:
                    if dk in confirmed_set:
                        baseline.pop(dk, None)
                        alerted_digests.pop(dk, None)
                        alerted_refs.pop(dk, None)

        state["baseline_files"] = baseline
        state["alerted_digests"] = alerted_digests
        state["alerted_broken_refs"] = alerted_refs
        if not timed_out_mid_loop:
            state["confirmed_paths"] = []
            state["confirmed_versions"] = {}
            state["confirmed_events"] = []
            state["opaque_mutation_in_turn"] = False
        _save_state(sess_dir, cid, state, prev_raw)

        if not issues:
            return {}

        reason = (
            "[Serena 记忆安全守门员] 检测到项目记忆存在以下待处理的凭据或引用问题，请核实并脱敏/修复后再结束回复（切勿盲目删除原有文件）：\n"
            + "\n".join(issues)
        )
        return {"decision": "continue", "reason": reason}


def run_hook(payload: dict, deadline: float | None = None) -> dict:
    dl = deadline if deadline is not None else (time.monotonic() + 3.5)
    ev = str(payload.get("hookEventName") or "").strip()
    if ev == "SessionStart":
        return _handle_session_start(payload, dl)
    if ev == "PreInvocation":
        return _handle_pre_invocation(payload, dl)
    if ev == "PostToolUse":
        return _handle_post_tool_use(payload, dl)
    if ev == "Stop":
        return _handle_stop(payload, dl)
    return {}


def main() -> None:
    deadline = time.monotonic() + 3.5
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", newline="\n")

    try:
        raw = sys.stdin.read().lstrip("\ufeff").strip()
        if not raw:
            sys.stdout.write("{}\n")
            return
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            sys.stdout.write("{}\n")
            return
        res = run_hook(payload, deadline)
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
    except Exception:
        sys.stdout.write("{}\n")
    finally:
        sys.stdout.flush()


if __name__ == "__main__":
    main()
