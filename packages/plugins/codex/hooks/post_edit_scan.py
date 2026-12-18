"""Universal optional PostToolUse hook for QuantumPatch across Claude Code, Codex, and Antigravity.

Off by default. Set ``QUANTUMPATCH_POST_EDIT_HOOK=1`` (or ``true``/``yes``/``on``) to enable.
Uses only public ``quantumpatch_engine`` APIs.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ENABLED_VALUES = {"1", "true", "yes", "on"}
MAX_FILE_BYTES = 512 * 1024
VALID_AGENTS = ("auto", "claude", "codex", "antigravity")


def is_hook_enabled() -> bool:
    return os.environ.get("QUANTUMPATCH_POST_EDIT_HOOK", "").strip().lower() in ENABLED_VALUES


def detect_agent(payload: dict, requested: str) -> str:
    if requested != "auto":
        return requested
    if "toolCall" in payload or "hookEventName" in payload:
        return "antigravity"
    if "hook_event_name" in payload or "tool_output" in payload:
        return "codex"
    return "claude"


def extract_file_and_cwd(payload: dict) -> tuple[str | None, str | None]:
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    if not cwd:
        ws = payload.get("workspacePaths")
        if isinstance(ws, list) and ws and isinstance(ws[0], str):
            cwd = ws[0]

    # Claude Code & Codex shape: {"tool_input": {"file_path": "..."}}
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        for key in ("file_path", "path", "target_file"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                return val, cwd

    # Antigravity camelCase shape: {"toolCall": {"args": {"Path": "..."}}}
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            for key in ("Path", "TargetFile", "file_path", "path"):
                val = args.get(key)
                if isinstance(val, str) and val.strip():
                    return val, cwd

    return None, cwd


def resolve_edited_file(payload: dict) -> tuple[Path, str] | None:
    raw_path, cwd_raw = extract_file_and_cwd(payload)
    if not raw_path:
        return None

    cwd = Path(cwd_raw).resolve() if cwd_raw and cwd_raw.strip() else Path.cwd().resolve()
    candidate = Path(raw_path)
    target = candidate.resolve() if candidate.is_absolute() else (cwd / candidate).resolve()
    if not target.is_file():
        return None

    try:
        rel = target.relative_to(cwd).as_posix()
    except ValueError:
        rel = target.name
    return target, rel


def scan_edited_file(target: Path, rel_path: str) -> list[dict]:
    if target.stat().st_size > MAX_FILE_BYTES:
        return []

    from quantumpatch_engine import scan_text
    from quantumpatch_engine.scanner.engine import detect_language

    lang = detect_language(target)
    if not lang:
        return []

    text = target.read_text(encoding="utf-8", errors="replace")
    candidates = scan_text(rel_path, text, lang, False)
    return [
        {
            "line": c.line_start,
            "algorithm": c.algorithm,
            "fix_tier": c.fix_tier,
            "recommended_target": c.recommended_target,
        }
        for c in candidates
        if not c.in_comment and c.detector != "mention"
    ]


def format_summary(rel_path: str, findings: list[dict], agent: str) -> str:
    fix_hint = "/quantumpatch:pqc-fix" if agent == "claude" else "the pqc-fix skill"
    lines = [f"QuantumPatch post-edit scan found {len(findings)} crypto issue(s) in {rel_path}:"]
    for item in findings[:10]:
        lines.append(
            f"- Line {item['line']}: {item['algorithm']} ({item['fix_tier']}) -> {item['recommended_target']}"
        )
    if len(findings) > 10:
        lines.append(f"- ...and {len(findings) - 10} more. Run {fix_hint} for details.")
    return "\n".join(lines)


def format_output(agent: str, summary: str) -> dict:
    if agent == "antigravity":
        # Antigravity PostToolUse uses strict protojson: only {} or {"overwriteResult": "..."} is valid.
        return {"overwriteResult": f"File updated.\n\n{summary}"}
    if agent == "codex":
        return {"additionalContext": summary}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": summary,
        }
    }


def _emit_noop(agent: str) -> int:
    if agent == "antigravity":
        sys.stdout.write("{}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumPatch post-edit cryptographic scan hook.")
    parser.add_argument("--agent", choices=VALID_AGENTS, default="auto")
    args = parser.parse_args(argv)

    if not is_hook_enabled():
        return _emit_noop(args.agent)

    raw = sys.stdin.read()
    if not raw.strip():
        return _emit_noop(args.agent)

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return _emit_noop(args.agent)

    if not isinstance(payload, dict):
        return _emit_noop(args.agent)

    agent = detect_agent(payload, args.agent)
    resolved = resolve_edited_file(payload)
    if resolved is None:
        return _emit_noop(agent)

    target, rel_path = resolved
    try:
        findings = scan_edited_file(target, rel_path)
    except Exception:
        return _emit_noop(agent)

    if not findings:
        return _emit_noop(agent)

    summary = format_summary(rel_path, findings, agent)
    sys.stdout.write(json.dumps(format_output(agent, summary)) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
