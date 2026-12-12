"""fast-decomp integration: project lifecycle, sessions, stage records."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from . import __version__
from . import triage
from .errors import GateError, XaError
from .stages import STAGE_FD_ANNOTATE, STAGE_FD_OPEN
from .toolchain import Settings, Toolchain
from .tools import fastdecomp
from .tools.fastdecomp import FastDecompSession
from .util import safe_name, sha256_file, write_json
from .workspace import Workspace

NATIVE_ARCH = "x86-64"
SUPPORTED_FORMATS = (triage.FORMAT_PE, triage.FORMAT_ELF)


def require_native(facts: dict) -> None:
    """Gate fast-decomp on x86-64 PE/ELF; everything else hands off."""
    if facts.get("format") not in SUPPORTED_FORMATS:
        raise GateError(
            "native.format",
            f"fast-decomp needs PE/ELF, got {facts.get('format')}",
            result="not_run",
            code="native.format",
        )
    if facts.get("arch") != NATIVE_ARCH:
        raise GateError(
            "native.arch",
            f"fast-decomp supports x86-64 only (got {facts.get('arch')}); "
            "hand off to the ida/ghidra/binja skills",
            result="not_run",
            code="native.arch",
        )


def project_rel(sample: Path) -> str:
    return f"artifacts/decompile/{safe_name(sample.stem)}.fdproj"


INVENTORY_REL = "artifacts/decompile/inventory.json"
INVENTORY_FUNCTIONS = 200
INVENTORY_DECOMPILES = 8
INVENTORY_TEXT = 20000


def _address_key(value: Any) -> int:
    try:
        return int(str(value), 16) if value else -1
    except (TypeError, ValueError):
        return -1


def inventory(session: FastDecompSession, entry: str | None = None) -> dict:
    """Function list plus the first few decompiled bodies, entry first.

    The report cites this instead of reopening fast-decomp; bounded so a large
    binary cannot turn one artifact into a megabyte dump.
    """
    listing = session.functions(limit=INVENTORY_FUNCTIONS)
    functions = [
        {"address": item.get("address"), "name": item.get("name") or "", "size": item.get("size")}
        for item in listing.get("functions") or []
    ]
    entry_key = _address_key(entry)
    ordered = sorted(
        functions,
        key=lambda item: (_address_key(item["address"]) != entry_key, _address_key(item["address"])),
    )
    decompiled: list[dict] = []
    for item in ordered[:INVENTORY_DECOMPILES]:
        try:
            result = session.decompile(address=item["address"])
        except XaError as exc:
            decompiled.append({**item, "state": "error", "truncated": False, "text": "", "error": exc.message})
            continue
        text = str(result.get("text") or "")
        decompiled.append(
            {
                **item,
                "state": result.get("state"),
                "truncated": bool(result.get("truncated")) or len(text) > INVENTORY_TEXT,
                "text": text[:INVENTORY_TEXT],
            }
        )
    return {
        "entry": entry,
        "total": int(listing.get("total") or len(functions)),
        "functions": functions,
        "decompiled": decompiled,
    }


def open(
    ws: Workspace,
    *,
    jobs: int = 0,
    toolchain: Toolchain | None = None,
    request_timeout: int = fastdecomp.DEFAULT_REQUEST_TIMEOUT,
    record_stage: bool = True,
) -> tuple[FastDecompSession, dict]:
    """Start a resident session for the active sample and record ``decompile:open``."""
    started = time.monotonic()
    toolchain = toolchain or Toolchain(Settings.load())
    exe = toolchain.path("fast-decomp")
    sample = ws.active_sample_path()
    facts = triage.facts_for(ws, sample)
    require_native(facts)

    project_dir = ws.artifact_path(project_rel(sample))
    init_log = ws.log_path("fd-project-init")
    fastdecomp.ensure_project(exe, sample, project_dir, cwd=ws.root, log_path=init_log)

    session = FastDecompSession(
        sample,
        project_dir,
        exe=exe,
        jobs=jobs,
        log_path=ws.log_path("fast-decomp-serve"),
        request_timeout=request_timeout,
    )
    try:
        info = session.start()
    except Exception:
        session.close()
        raise

    session_artifact = "artifacts/decompile/session.json"
    artifacts = [session_artifact]
    decompiled = 0
    if record_stage:
        # Ad-hoc sessions must not touch the artifact an earlier stage anchored its hash to.
        write_json(
            ws.artifact_path(session_artifact),
            {
                "binary": str(sample),
                "sha256": sha256_file(sample),
                "project": str(project_dir),
                "info": info,
                "tool": str(exe),
            },
        )
        inv = inventory(session, facts.get("entry"))
        write_json(ws.artifact_path(INVENTORY_REL), inv)
        artifacts.append(INVENTORY_REL)
        decompiled = len(inv["decompiled"])
    functions = int((info or {}).get("functions") or 0)
    ok = functions > 0
    if not record_stage:
        return session, info
    ws.record_stage(
        {
            "id": STAGE_FD_OPEN,
            "status": "ok" if ok else "failed",
            "tool": "fast-decomp",
            "tool_version": str((info or {}).get("version") or __version__),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": [str(exe), "serve", str(sample), "--project", str(project_dir)],
            "exit_code": 0 if ok else 1,
            "summary": (
                f"fast-decomp session open: {functions} functions, {decompiled} decompiled, "
                f"format {info.get('format') if info else '?'}, token {session.token}"
            ),
            "artifacts": artifacts,
            "verification": {
                "gate": "decompile.session",
                "result": "pass" if ok else "fail",
                "detail": "info.functions > 0" if ok else "no functions discovered",
            },
            "error": None
            if ok
            else {"message": "fast-decomp discovered no functions", "code": "decompile.empty"},
            "data": {
                "functions": functions,
                "decompiled": decompiled,
                "project": project_rel(sample),
                "token": session.token,
            },
        }
    )
    return session, info


def annotate(
    ws: Workspace,
    session: FastDecompSession,
    *,
    records: list[dict] | None = None,
    record: dict | None = None,
    types: str | None = None,
    dry_run: bool = False,
) -> dict:
    """Send annotations and record ``decompile:annotate``."""
    started = time.monotonic()
    result = session.annotate(record=record, records=records, types=types, dry_run=dry_run)
    artifact_rel = "artifacts/decompile/annotations.jsonl"
    if records:
        path = ws.artifact_path(artifact_rel)
        with open(path, "a", encoding="utf-8") as fh:
            for item in records:
                fh.write(json.dumps(item, ensure_ascii=False) + "\n")
    elif record:
        path = ws.artifact_path(artifact_rel)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    elif types:
        path = ws.artifact_path("artifacts/decompile/types.h")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(types.rstrip() + "\n")

    results = result.get("results") or []
    refused = [r for r in results if not r.get("ok")]
    drafted = not dry_run
    status = "ok" if not refused and drafted else "partial"
    detail = "; ".join(
        f"{r.get('input', '?')}: {'; '.join(r.get('problems') or [])}" for r in refused
    )
    ws.record_stage(
        {
            "id": STAGE_FD_ANNOTATE,
            "status": status,
            "tool": "fast-decomp",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "argv": ["annotate"],
            "exit_code": 1 if refused else 0,
            "summary": (
                f"{len(results) - len(refused)} written, {len(refused)} refused"
                + (" (dry run)" if dry_run else "")
                + (f", {result.get('added')} types added" if result.get("added") else "")
            ),
            "artifacts": [artifact_rel]
            if records or record
            else (["artifacts/decompile/types.h"] if types else []),
            "verification": {
                "gate": "decompile.annotate",
                "result": "pass" if not refused and not dry_run else ("fail" if refused else "not_run"),
                "detail": detail or ("dry run: nothing written" if dry_run else ""),
            },
            "error": {"message": detail, "code": "annotate.refused"} if refused else None,
        }
    )
    return result


def call(session: FastDecompSession, op: str, params: dict | None = None) -> Any:
    """Run one whitelisted fast-decomp op."""
    if op not in fastdecomp.OPS:
        raise XaError(f"unsupported fast-decomp op: {op}", code="bad-param")
    return session.request(op, params or {})
