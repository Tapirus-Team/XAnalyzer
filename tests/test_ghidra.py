from __future__ import annotations

import json
from pathlib import Path

import pytest

from xanalyzer import decompile
from xanalyzer.errors import GateError, ToolError, XaError
from xanalyzer.tools import ghidra
from xanalyzer.util import ToolRun, read_json

INVENTORY = {
    "backend": "ghidra",
    "entry": "0x401000",
    "total": 7,
    "threads": 4,
    "workers": 4,
    "elapsed_ms": 123,
    "functions": [
        {"address": "0x401000", "name": "entry", "size": 10},
        {"address": "0x401010", "name": "FUN_00401010", "size": 5},
    ],
    "decompiled": [
        {
            "address": "0x401000",
            "name": "entry",
            "size": 10,
            "state": "ok",
            "truncated": False,
            "text": "int entry(void)\r\n{\r\n  return 0;\r\n}",
        }
    ],
    "unresolved": [{"address": "0x401010", "error": "bad instruction"}],
}

SUMMARY = "INFO  XaDecompileParallel.java> xa-ghidra: 1/1 decompiled, 123 ms, threads=4, workers=4 -> {path}\n"


def _fake_run(monkeypatch, *, inventory: dict | None = INVENTORY, stdout: str | None = None):
    calls: list[list[str]] = []

    def run(argv, **kwargs):
        argv = [str(item) for item in argv]
        calls.append(argv)
        if inventory is not None:
            out_dir = Path(argv[-3])
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
        return ToolRun(
            argv=argv,
            cwd=str(kwargs.get("cwd")),
            exit_code=0,
            stdout=stdout if stdout is not None else SUMMARY.format(path=argv[-3]),
        )

    monkeypatch.setattr(ghidra, "run_process", run)
    return calls


def _session(tmp_path, **kwargs):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    return ghidra.GhidraSession(
        sample,
        tmp_path / "proj",
        launcher=tmp_path / "ghidra" / "support" / "analyzeHeadless.bat",
        script=tmp_path / "scripts" / "ghidra" / "XaDecompileParallel.java",
        out_dir=tmp_path / "out",
        **kwargs,
    )


def test_require_gates_missing_install(tmp_path):
    with pytest.raises(GateError) as exc:
        ghidra.require(None, tmp_path)
    assert exc.value.code == "native.ghidra_missing"
    assert exc.value.result == "not_run"

    with pytest.raises(GateError) as exc:
        ghidra.require(tmp_path / "nowhere", tmp_path)
    assert exc.value.code == "native.ghidra_missing"


def test_require_gates_incomplete_install(tmp_path):
    install = tmp_path / "ghidra"
    install.mkdir()
    with pytest.raises(GateError) as exc:
        ghidra.require(install, tmp_path)
    assert exc.value.code == "native.ghidra_missing"


def test_require_gates_missing_script(tmp_path):
    install = tmp_path / "ghidra"
    launcher = ghidra.launcher(install)
    launcher.parent.mkdir(parents=True)
    launcher.write_text("", encoding="utf-8")
    with pytest.raises(GateError) as exc:
        ghidra.require(install, tmp_path)
    assert exc.value.code == "native.ghidra_script"


def test_run_imports_then_reuses_project(tmp_path, monkeypatch):
    calls = _fake_run(monkeypatch)
    session = _session(tmp_path, limit=8, threads=0)
    info = session.run()

    first = calls[0]
    assert "-import" in first and str(session.binary) in first
    assert "-process" not in first
    assert first[-3:] == [str(session.out_dir), "8", "0"]
    assert info["functions"] == 7
    assert info["decompiled"] == 1
    assert info["workers"] == 4
    assert info["cached"] is False

    (session.project_dir / f"{ghidra.PROJECT_NAME}.gpr").write_text("", encoding="utf-8")
    info = session.run()
    second = calls[1]
    assert "-process" in second and "-noanalysis" in second
    assert second[second.index("-process") + 1] == session.binary.name
    assert "-import" not in second
    assert info["cached"] is True


def test_run_requires_inventory(tmp_path, monkeypatch):
    _fake_run(monkeypatch, inventory=None)
    session = _session(tmp_path)
    with pytest.raises(ToolError) as exc:
        session.run()
    assert exc.value.code == "ghidra.inventory"


def test_run_requires_summary_line(tmp_path, monkeypatch):
    _fake_run(monkeypatch, stdout="nothing here\n")
    session = _session(tmp_path)
    with pytest.raises(ToolError) as exc:
        session.run()
    assert exc.value.code == "ghidra.inventory"


def test_request_serves_inventory(tmp_path):
    session = _session(tmp_path)
    session.inventory = INVENTORY
    session.info = {"backend": "ghidra", "functions": 7}

    assert session.request("info")["functions"] == 7
    listing = session.request("functions", {"limit": 1})
    assert listing["total"] == 7
    assert listing["functions"] == [{"address": "0x401000", "name": "entry", "size": 10}]

    body = session.request("decompile", {"address": "0X401000"})
    assert body["state"] == "ok"

    with pytest.raises(XaError) as exc:
        session.request("decompile", {"address": "0x401010"})
    assert exc.value.code == "ghidra.decompile"

    with pytest.raises(XaError) as exc:
        session.request("decompile", {"address": "0x999999"})
    assert exc.value.code == "ghidra.address"

    with pytest.raises(XaError) as exc:
        session.request("xrefs", {"address": "0x401000"})
    assert exc.value.code == "ghidra.op"


def test_write_inventory_marks_backend_and_normalizes(tmp_path):
    path = tmp_path / "inventory.json"
    out = ghidra.write_inventory(path, INVENTORY, oep="0x401005")
    assert read_json(path)["backend"] == "ghidra"
    assert out["oep"] == "0x401005"
    assert out["priorities"] == ["0x401005", "0x401000"]
    assert "\r" not in out["decompiled"][0]["text"]


def test_backend_for_dispatch():
    assert decompile.backend_for({"format": "PE", "arch": "x86-64", "bits": 64}) == "fast-decomp"
    assert decompile.backend_for({"format": "ELF", "arch": "x86-64", "bits": 64}) == "fast-decomp"
    assert decompile.backend_for({"format": "PE", "arch": "x86", "bits": 32}) == "ghidra"

    with pytest.raises(GateError) as exc:
        decompile.backend_for({"format": "PE", "arch": "aarch64", "bits": 64})
    assert exc.value.code == "native.arch"

    with pytest.raises(GateError) as exc:
        decompile.backend_for({"format": "APK", "arch": "arm64", "bits": 64})
    assert exc.value.code == "native.format"
