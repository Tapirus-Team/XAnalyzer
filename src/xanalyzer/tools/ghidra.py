"""Ghidra headless backend: parallel decompilation for non-x86-64 samples.

fast-decomp refuses PE32/ELF32 at load time, so those samples go here: one
analyzeHeadless run with ``scripts/ghidra/XaDecompileParallel.java`` writes an
``inventory.json`` shaped like fast-decomp's, and the report reads either.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

from ..errors import GateError, ToolError, XaError
from ..util import read_json, run_process, write_json

DEFAULT_TIMEOUT = 1800
SCRIPT_REL = Path("scripts") / "ghidra" / "XaDecompileParallel.java"
PROJECT_NAME = "Xa"
SUPPORTED_OPS = ("info", "functions", "decompile")
_SUMMARY = re.compile(r"xa-ghidra: (\d+)/(\d+) decompiled, (\d+) ms, threads=(\d+), workers=(\d+)")


def launcher(install: Path) -> Path:
    """The headless launcher inside a Ghidra install."""
    name = "analyzeHeadless.bat" if sys.platform == "win32" else "analyzeHeadless"
    return install / "support" / name


def require(install: Path | None, repo: Path) -> tuple[Path, Path]:
    """Gate on a usable install plus the postScript; returns (launcher, script)."""
    if install is None or not install.is_dir():
        raise GateError(
            "native.ghidra_missing",
            "ghidra install not found; set XA_GHIDRA or config ghidra=",
            result="not_run",
            code="native.ghidra_missing",
        )
    exe = launcher(install)
    if not exe.is_file():
        raise GateError(
            "native.ghidra_missing",
            f"{exe} is missing (Ghidra install incomplete?)",
            result="not_run",
            code="native.ghidra_missing",
        )
    script = repo / SCRIPT_REL
    if not script.is_file():
        raise GateError(
            "native.ghidra_script",
            f"postScript not found at {script}",
            result="not_run",
            code="native.ghidra_script",
        )
    return exe, script


def version(install: Path) -> str:
    """``application.version`` from the install; empty when unreadable."""
    path = install / "Ghidra" / "application.properties"
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("application.version="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


class GhidraSession:
    """Batch backend exposed through the fast-decomp session surface.

    There is no resident process: :meth:`run` executes one headless pass and
    leaves the inventory on disk, and the read ops answer from it.
    """

    def __init__(
        self,
        binary: str | Path,
        project_dir: str | Path,
        *,
        launcher: Path,
        script: Path,
        out_dir: str | Path,
        limit: int = 8,
        threads: int = 0,
        timeout: int = DEFAULT_TIMEOUT,
        log_path: str | Path | None = None,
    ) -> None:
        self.binary = Path(binary)
        self.project_dir = Path(project_dir)
        self.launcher = Path(launcher)
        self.script = Path(script)
        self.out_dir = Path(out_dir)
        self.limit = limit
        self.threads = threads
        self.timeout = timeout
        self.log_path = Path(log_path) if log_path else None
        self.token: str = "ghidra"
        self.info: dict | None = None
        self.argv: list[str] = []
        self.inventory: dict | None = None
        self._closed = False

    # -- lifecycle -------------------------------------------------------
    def run(self) -> dict:
        """Import on first use, then decompile; returns the parsed info."""
        self.project_dir.mkdir(parents=True, exist_ok=True)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        cached = (self.project_dir / f"{PROJECT_NAME}.gpr").is_file()
        argv = [str(self.launcher), str(self.project_dir), PROJECT_NAME]
        if cached:
            argv += ["-process", self.binary.name, "-noanalysis"]
        else:
            argv += ["-import", str(self.binary)]
        argv += [
            "-scriptPath",
            str(self.script.parent),
            "-postScript",
            self.script.name,
            str(self.out_dir),
            str(self.limit),
            str(self.threads),
        ]
        self.argv = argv
        run = run_process(
            argv,
            cwd=self.project_dir.parent,
            timeout=self.timeout,
            log_path=self.log_path,
        )
        inventory_path = self.out_dir / "inventory.json"
        summary = _SUMMARY.search(run.stdout or "")
        if not inventory_path.is_file() or summary is None:
            raise ToolError(
                "ghidra produced no inventory"
                + (f": {run.stdout.strip().splitlines()[-1]}" if run.stdout.strip() else ""),
                code="ghidra.inventory",
                argv=argv,
                exit_code=run.exit_code,
                stdout=run.stdout,
                stderr=run.stderr,
            )
        self.inventory = read_json(inventory_path)
        ok, total, elapsed, threads, workers = summary.groups()
        self.info = {
            "backend": "ghidra",
            "functions": int(self.inventory.get("total") or 0),
            "decompiled": int(ok),
            "requested": int(total),
            "threads": int(threads),
            "workers": int(workers),
            "elapsed_ms": int(elapsed),
            "entry": self.inventory.get("entry"),
            "project": str(self.project_dir),
            "cached": cached,
            "exe": str(self.launcher),
        }
        return self.info

    def close(self) -> None:
        self._closed = True

    # -- read ops --------------------------------------------------------
    def request(self, op: str, params: dict | None = None) -> Any:
        if op not in SUPPORTED_OPS:
            raise XaError(
                f"ghidra backend supports {', '.join(SUPPORTED_OPS)}; {op!r} needs a "
                "resident decompiler (x86-64 fast-decomp, or IDA)",
                code="ghidra.op",
            )
        inventory = self.inventory or {}
        params = params or {}
        if op == "info":
            return self.info or {}
        if op == "functions":
            listing = [
                {key: item.get(key) for key in ("address", "name", "size")}
                for item in inventory.get("functions") or []
            ]
            limit = int(params.get("limit") or len(listing) or 0)
            return {"total": inventory.get("total"), "functions": listing[:limit]}
        address = params.get("address")
        if not address:
            raise XaError("ghidra decompile needs an address", code="bad-param")
        for body in inventory.get("decompiled") or []:
            if _same_address(body.get("address"), address):
                return body
        for item in inventory.get("unresolved") or []:
            if _same_address(item.get("address"), address):
                raise XaError(
                    f"decompile failed at {address}: {item.get('error') or 'unknown'}",
                    code="ghidra.decompile",
                )
        raise XaError(f"{address} is not in the ghidra inventory", code="ghidra.address")


def _same_address(left: Any, right: Any) -> bool:
    try:
        return int(str(left), 16) == int(str(right), 16)
    except (TypeError, ValueError):
        return False


def write_inventory(path: str | Path, inventory: dict, *, oep: str | None = None) -> dict:
    """Add the keys fast-decomp's inventory carries and store it."""
    entry = inventory.get("entry")
    out = {
        "backend": "ghidra",
        "entry": entry,
        "oep": oep,
        "priorities": [value for value in (oep, entry) if value],
        "total": inventory.get("total"),
        "threads": inventory.get("threads"),
        "workers": inventory.get("workers"),
        "elapsed_ms": inventory.get("elapsed_ms"),
        "functions": inventory.get("functions") or [],
        "decompiled": [
            {
                **item,
                "text": str(item.get("text") or "")
                .replace("\r\n", "\n")
                .replace("\r", "\n"),
            }
            for item in inventory.get("decompiled") or []
        ],
        "unresolved": inventory.get("unresolved") or [],
        "thunks": inventory.get("thunks") or [],
    }
    write_json(path, out)
    return out
