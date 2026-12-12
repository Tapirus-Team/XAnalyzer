"""xa-emu wrapper: controlled emulation, trace/dump collection, diff."""

from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path

from . import __version__
from .errors import GateError, ToolError, XaError
from .stages import STAGE_EMU
from .toolchain import Settings, Toolchain
from .util import run_process, safe_name, sha256_file, write_json
from .workspace import Workspace

EXIT_OK = 0
PARTIAL_REASONS = {"limit", "timeout", "requested", "halted"}
FAILED_REASONS = {"unsupported", "invalid", "syscall", "interrupt", "error"}
STACK_DUMP_NAME = "memory.bin"


def exe_path(toolchain: Toolchain) -> Path:
    return toolchain.path("xa-emu")


def build_argv(
    exe: str | Path,
    *,
    mode: str,
    image: str | Path | None,
    code: str | Path | None,
    base: int | None,
    start: int | None,
    until: int | None,
    args: list[int],
    regs: dict[str, int] | None,
    max_steps: int | None,
    timeout_ms: int | None,
    stack: int | None,
    trace: str | Path | None,
    dump: str | Path | None,
    watch_writes: bool,
    watch_regs: list[str] | None = None,
    reads: str | Path | None = None,
    writes: str | Path | None = None,
) -> list[str]:
    argv = [str(exe), "run", "--json"]
    if mode == "pe":
        if image is None:
            raise XaError("mode=pe needs an image", code="bad-param")
        argv += ["--image", str(image)]
    elif mode == "code":
        if code is None or base is None:
            raise XaError("mode=code needs code and base", code="bad-param")
        argv += ["--code", str(code), "--base", hex(base)]
    else:
        raise XaError(f"unknown emulation mode: {mode!r}", code="bad-param")
    if start is not None:
        argv += ["--start", hex(start)]
    if until is not None:
        argv += ["--until", hex(until)]
    for value in args:
        argv += ["--arg", hex(value)]
    for name, value in (regs or {}).items():
        argv += ["--reg", f"{name}={hex(value)}"]
    if max_steps is not None:
        argv += ["--max-steps", str(int(max_steps))]
    if timeout_ms is not None:
        argv += ["--timeout-ms", str(int(timeout_ms))]
    if stack is not None:
        argv += ["--stack", str(int(stack))]
    if trace is not None:
        argv += ["--trace", str(trace)]
    if dump is not None:
        argv += ["--dump", str(dump)]
    if watch_writes:
        argv.append("--watch-writes")
    if watch_regs:
        argv += ["--watch-regs", ",".join(watch_regs)]
    if reads is not None:
        argv += ["--reads", str(reads)]
    if writes is not None:
        argv += ["--writes", str(writes)]
    return argv


def run(
    ws: Workspace,
    *,
    mode: str = "pe",
    code: str | Path | None = None,
    base: int | None = None,
    start: int | None = None,
    until: int | None = None,
    args: list[int] | None = None,
    regs: dict[str, int] | None = None,
    max_steps: int | None = None,
    timeout_ms: int | None = None,
    stack: int | None = None,
    trace: bool = True,
    dump: bool = False,
    watch_writes: bool = False,
    watch_regs: list[str] | None = None,
    reads: bool = False,
    writes: bool = False,
    toolchain: Toolchain | None = None,
    record: bool = True,
) -> dict:
    """Run one emulation inside the workspace and record ``emu:run``."""
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    exe = exe_path(tc)
    run_id = _next_run_id(ws)
    out_dir = ws.artifact_path(f"artifacts/emu/{run_id}")
    trace_path = out_dir / "trace.jsonl" if trace else None
    dump_path = out_dir / STACK_DUMP_NAME if dump else None
    reads_path = out_dir / "reads.jsonl" if reads else None
    writes_path = out_dir / "writes.jsonl" if writes else None
    image = ws.active_sample_path() if mode == "pe" else None
    # cwd is the workspace, so a bare --code path would resolve there
    code_path = str(Path(code).expanduser().resolve()) if code is not None else None
    argv = build_argv(
        exe,
        mode=mode,
        image=image,
        code=code_path,
        base=base,
        start=start,
        until=until,
        args=args or [],
        regs=regs,
        max_steps=max_steps,
        timeout_ms=timeout_ms,
        stack=stack,
        trace=trace_path,
        dump=dump_path,
        watch_writes=watch_writes,
        watch_regs=watch_regs,
        reads=reads_path,
        writes=writes_path,
    )
    run = run_process(argv, cwd=ws.root, timeout=tc.settings.timeout_sec * 4, check=False)
    payload = _parse_stdout(run, "run")
    result_rel = f"artifacts/emu/{run_id}/result.json"
    write_json(
        ws.artifact_path(result_rel),
        {
            "argv": argv,
            "exit_code": run.exit_code,
            "duration_ms": run.duration_ms,
            "target": str(image or code),
            "result": payload,
        },
    )
    artifacts = [result_rel]
    if trace_path is not None and trace_path.is_file():
        artifacts.append(_rel(ws, trace_path))
    if dump_path is not None and dump_path.is_file():
        artifacts.append(_rel(ws, dump_path))
    if reads_path is not None and reads_path.is_file():
        artifacts.append(_rel(ws, reads_path))
    if writes_path is not None and writes_path.is_file():
        artifacts.append(_rel(ws, writes_path))

    stop_reason = payload.get("stop_reason") or "error"
    if stop_reason == "exit" and payload.get("ok"):
        status, gate = "ok", "pass"
    elif stop_reason in PARTIAL_REASONS:
        status, gate = "partial", "not_run"
    else:
        status, gate = "failed", "fail"
    error = payload.get("error")
    detail = _detail(payload, stop_reason)
    entry = {
        "id": STAGE_EMU,
        "status": status,
        "tool": "xa-emu",
        "tool_version": __version__,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "argv": argv,
        "exit_code": run.exit_code,
        "summary": (
            f"{mode} emulation stopped: {stop_reason} after {payload.get('steps')} steps"
            + (f", rax={payload.get('return_value')}" if payload.get("return_value") else "")
            + ("; imports are emulated stubs" if payload.get("imports_emulated") else "")
        ),
        "artifacts": artifacts,
        "verification": {"gate": "emu.run", "result": gate, "detail": detail},
        "error": error if status == "failed" else None,
        "data": {
            "run_id": run_id,
            "stop_reason": stop_reason,
            "steps": payload.get("steps"),
            "return_value": payload.get("return_value"),
            "non_deterministic": payload.get("non_deterministic"),
        },
    }
    stage = ws.record_stage(entry) if record else None
    return {
        "ok": gate == "pass",
        "run_id": run_id,
        "status": status,
        "gate": gate,
        "result": payload,
        "artifacts": artifacts,
        "stage": stage,
        "argv": argv,
        "exit_code": run.exit_code,
    }


def diff(
    ws: Workspace,
    first: dict,
    second: dict,
    *,
    compare_stack: bool = False,
    toolchain: Toolchain | None = None,
) -> dict:
    """Run two configurations and compare the return value (and optionally the stack)."""
    started = time.monotonic()
    tc = toolchain or Toolchain(Settings.load())
    left = run(ws, toolchain=tc, record=False, dump=compare_stack, **first)
    right = run(ws, toolchain=tc, record=False, dump=compare_stack, **second)
    differences = []
    for key in ("ok", "stop_reason", "return_value"):
        if left["result"].get(key) != right["result"].get(key):
            differences.append(
                f"{key}: {left['result'].get(key)!r} != {right['result'].get(key)!r}"
            )
    left_hash = right_hash = None
    if compare_stack:
        left_hash = _stack_hash(ws, left["artifacts"])
        right_hash = _stack_hash(ws, right["artifacts"])
        if left_hash != right_hash:
            differences.append(f"stack sha256: {left_hash} != {right_hash}")
    both_exit = (
        left["result"].get("stop_reason") == "exit" and right["result"].get("stop_reason") == "exit"
    )
    matches = bool(both_exit and not differences)
    hard_failure = {
        left["result"].get("stop_reason"),
        right["result"].get("stop_reason"),
    } & FAILED_REASONS
    if matches:
        status, gate = "ok", "pass"
    elif both_exit or hard_failure:
        # a run that crashed cannot be compared; that is a failure, not a partial
        status, gate = "failed", "fail"
    else:
        # limit/timeout: the run stopped early, so nothing is proven either way
        status, gate = "partial", "not_run"
    payload = {
        "ok": matches,
        "matches": matches,
        "compare_stack": compare_stack,
        "differences": differences,
        "a": {
            "run_id": left["run_id"],
            "stop_reason": left["result"].get("stop_reason"),
            "return_value": left["result"].get("return_value"),
            "steps": left["result"].get("steps"),
            "stack_sha256": left_hash,
        },
        "b": {
            "run_id": right["run_id"],
            "stop_reason": right["result"].get("stop_reason"),
            "return_value": right["result"].get("return_value"),
            "steps": right["result"].get("steps"),
            "stack_sha256": right_hash,
        },
    }
    ws.record_stage(
        {
            "id": STAGE_EMU,
            "status": status,
            "tool": "xa-emu",
            "tool_version": __version__,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["emu", "diff"],
            "exit_code": 0 if matches else 1,
            "summary": (
                f"diff {left['run_id']} vs {right['run_id']}: "
                + ("identical" if matches else "; ".join(differences) or "a run did not exit")
            ),
            "artifacts": left["artifacts"] + right["artifacts"],
            "verification": {
                "gate": "emu.diff",
                "result": gate,
                "detail": "; ".join(differences)
                or ("" if both_exit else "both runs must stop with exit to compare"),
            },
            "error": None if matches else {"message": "; ".join(differences), "code": "emu.diff"},
            "data": {"compare_stack": compare_stack, "a": left["run_id"], "b": right["run_id"]},
        }
    )
    return payload


def _stack_hash(ws: Workspace, artifacts: list[str]) -> str | None:
    for rel in artifacts:
        if rel.endswith(STACK_DUMP_NAME):
            return sha256_file(ws.root / rel)
    return None


def _rel(ws: Workspace, path: Path) -> str:
    return path.resolve().relative_to(ws.root.resolve()).as_posix()


def _next_run_id(ws: Workspace) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"run-{stamp}"
    candidate = base
    index = 2
    while (ws.root / "artifacts" / "emu" / candidate).exists():
        candidate = f"{base}-{index}"
        index += 1
    return safe_name(candidate)


def _parse_stdout(run, what: str) -> dict:
    text = (run.stdout or "").strip()
    if not text:
        raise ToolError(
            f"xa-emu produced no JSON for {what}",
            code="emu.bridge",
            argv=run.argv,
            exit_code=run.exit_code,
            stderr=run.stderr,
        )
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolError(
            f"xa-emu wrote non-JSON: {exc}",
            code="emu.bridge",
            argv=run.argv,
            exit_code=run.exit_code,
            stdout=text[:2000],
            stderr=run.stderr,
        ) from exc
    if not isinstance(payload, dict):
        raise ToolError("xa-emu returned a non-object", code="emu.bridge", argv=run.argv, stdout=text[:500])
    return payload


def _detail(payload: dict, stop_reason: str) -> str:
    error = payload.get("error") or {}
    if stop_reason == "exit":
        return "stopped at the sentinel / --until address"
    if stop_reason in ("limit", "timeout"):
        return f"{stop_reason}: emulation did not finish (not a success)"
    if error:
        address = error.get("address") or "?"
        return f"{stop_reason} at {address}: {error.get('message', '')}"
    return f"stopped with {stop_reason}"


def check_available(toolchain: Toolchain) -> None:
    """Raise when PE emulation is unavailable (code-only build)."""
    toolchain.probe()
    if not toolchain.features.get("emu_pe"):
        raise GateError(
            "emu.pe_unavailable",
            "xa-emu was built without PE support (code-only)",
            result="not_run",
            code="emu.pe_unavailable",
        )
