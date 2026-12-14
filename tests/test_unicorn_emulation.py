"""Unicorn backend: PE32 mapping, 32-bit code, engine routing and fallback."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import pe_gnu_marker

from xanalyzer import emulate, triage, unicorn_engine
from xanalyzer.errors import GateError, XaError
from xanalyzer.toolchain import Settings, Toolchain
from xanalyzer.workspace import Workspace

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PE32 = FIXTURES / "pe32-synthetic.exe"


@pytest.fixture(scope="module")
def toolchain():
    tc = Toolchain(Settings.load())
    tc.probe()
    return tc


@pytest.fixture()
def pe32_ws(tmp_path):
    workspace = Workspace.create(PE32, tmp_path / "ws")
    triage.run(workspace)
    return workspace


@pytest.fixture()
def ws(tmp_path):
    workspace = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(workspace)
    return workspace


def test_pe32_auto_uses_unicorn_and_import_stub(pe32_ws, toolchain):
    result = emulate.run(pe32_ws, mode="pe", engine="auto", max_steps=100, toolchain=toolchain)

    assert result["engine"] == "unicorn"
    assert result["fallback_from"] is None
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"
    assert result["result"]["imports_emulated"] is True
    record = pe32_ws.latest("emu:run")
    assert record["tool"] == "unicorn"
    assert record["verification"]["result"] == "pass"
    assert record["data"]["engine"] == "unicorn"
    assert record["data"]["bits"] == 32


def test_code32_auto_uses_unicorn(pe32_ws, toolchain):
    result = emulate.run(
        pe32_ws,
        mode="code",
        code=FIXTURES / "mov_eax_42.bin",
        base=0x1000,
        bits=32,
        engine="auto",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["engine"] == "unicorn"
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"


def test_unicorn_x64_code_traces_like_xaemu(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_rax_42.bin",
        base=0x1000,
        engine="unicorn",
        max_steps=10,
        watch_regs=["rax", "rsp"],
        toolchain=toolchain,
    )

    assert result["engine"] == "unicorn"
    assert result["result"]["return_value"] == "0x2a"
    trace = ws.root / f"artifacts/emu/{result['run_id']}/trace.jsonl"
    entries = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
    assert entries[0]["regs"] == {"rax": "0x0", "rsp": "0x5000f000"}
    assert entries[-1]["regs"]["rax"] == "0x2a"


def test_unicorn_ud2_is_invalid(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "ud2.bin",
        base=0x1000,
        engine="unicorn",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["status"] == "failed"
    assert result["result"]["stop_reason"] == "invalid"
    assert result["result"]["error"]["code"] == "emu.invalid_instruction"


def test_auto_falls_back_when_xaemu_reports_unsupported(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_eax_42_sse.bin",
        base=0x1000,
        engine="auto",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["engine"] == "unicorn"
    assert result["fallback_from"] == "xa-emu:unsupported"
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x2a"
    record = ws.latest("emu:run")
    assert record["tool"] == "unicorn"
    assert record["data"]["engine"] == "unicorn"
    assert record["data"]["fallback_from"] == "xa-emu:unsupported"
    assert "fallback from xa-emu:unsupported" in record["summary"]


def test_explicit_xaemu_keeps_the_unsupported_result(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_eax_42_sse.bin",
        base=0x1000,
        engine="xa-emu",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["engine"] == "xa-emu"
    assert result["fallback_from"] is None
    assert result["result"]["stop_reason"] == "unsupported"


def test_pe32_watch_regs_use_32bit_names(pe32_ws, toolchain):
    result = emulate.run(
        pe32_ws,
        mode="pe",
        engine="unicorn",
        max_steps=10,
        watch_regs=["eip", "esp"],
        toolchain=toolchain,
    )

    trace = pe32_ws.root / f"artifacts/emu/{result['run_id']}/trace.jsonl"
    first = json.loads(trace.read_text(encoding="utf-8").splitlines()[0])
    assert first["eip"] == "0x401000"
    assert set(first["regs"]) == {"eip", "esp"}


def test_sys_images_are_rejected(tmp_path):
    sys_image = tmp_path / "driver.sys"
    sys_image.write_bytes(PE32.read_bytes())

    with pytest.raises(GateError) as exc:
        unicorn_engine.run(
            mode="pe",
            code=None,
            image=sys_image,
            base=None,
            bits=None,
            start=None,
            until=None,
            args=None,
            regs=None,
            max_steps=10,
            timeout_ms=1000,
            stack=None,
            trace_path=None,
            dump_path=None,
            watch_writes=False,
            watch_regs=None,
            reads_path=None,
            writes_path=None,
        )
    assert exc.value.code == "emu.kernel_unsupported"


def test_pe32_unknown_import_stops_before_guessing(tmp_path, toolchain):
    workspace = Workspace.create(FIXTURES / "pe32-unknown.exe", tmp_path / "ws")
    triage.run(workspace)

    result = emulate.run(workspace, mode="pe", engine="auto", max_steps=20, toolchain=toolchain)

    assert result["engine"] == "unicorn"
    assert result["result"]["stop_reason"] == "import"
    assert result["result"]["error"]["code"] == "emu.import_unknown"
    assert "MysteryApi" in result["result"]["error"]["message"]
    assert result["result"]["imports_emulated"] is False
    assert result["status"] == "failed"
    assert result["stage"]["verification"]["result"] == "fail"


def test_pe32_stdcall_import_pops_argument(tmp_path, toolchain):
    workspace = Workspace.create(FIXTURES / "pe32-stdcall.exe", tmp_path / "ws")
    triage.run(workspace)

    result = emulate.run(workspace, mode="pe", engine="auto", max_steps=20, toolchain=toolchain)

    assert result["engine"] == "unicorn"
    assert result["result"]["stop_reason"] == "exit"
    assert result["result"]["return_value"] == "0x0"


def test_dump_below_stack_base_is_empty(ws, toolchain):
    result = emulate.run(
        ws,
        mode="code",
        code=FIXTURES / "mov_rax_42.bin",
        base=0x1000,
        regs={"rsp": 0x2000},
        dump=True,
        engine="unicorn",
        max_steps=10,
        toolchain=toolchain,
    )

    assert result["result"]["stop_reason"] == "error"
    assert result["result"]["dump_start"] == "0x2000"
    dump = ws.root / f"artifacts/emu/{result['run_id']}/memory.bin"
    assert dump.read_bytes() == b""


def test_code64_requires_unicorn_when_xaemu_is_missing(ws, toolchain, monkeypatch):
    monkeypatch.setattr(emulate, "_xaemu_ready", lambda tc: False)
    monkeypatch.setattr(emulate, "_unicorn_available", lambda: False)

    with pytest.raises(GateError) as exc:
        emulate.run(
            ws,
            mode="code",
            code=FIXTURES / "mov_rax_42.bin",
            base=0x1000,
            engine="auto",
            toolchain=toolchain,
        )
    assert exc.value.code == "emu.unicorn_missing"


def test_explicit_xaemu_rejects_32bit_code(ws, toolchain):
    with pytest.raises(GateError) as exc:
        emulate.run(
            ws,
            mode="code",
            code=FIXTURES / "mov_eax_42.bin",
            base=0x1000,
            bits=32,
            engine="xa-emu",
            toolchain=toolchain,
        )
    assert exc.value.code == "emu.arch"


def test_pe32_requires_unicorn(pe32_ws, toolchain, monkeypatch):
    monkeypatch.setattr(emulate, "_unicorn_available", lambda: False)

    with pytest.raises(GateError) as exc:
        emulate.run(pe32_ws, mode="pe", engine="auto", toolchain=toolchain)
    assert exc.value.code == "emu.unicorn_missing"


def test_pe32_bits_conflict_is_not_run(pe32_ws, toolchain):
    with pytest.raises(GateError) as exc:
        emulate.run(
            pe32_ws,
            mode="pe",
            engine="unicorn",
            bits=64,
            max_steps=10,
            toolchain=toolchain,
        )
    assert exc.value.code == "emu.arch"


def test_unknown_engine_is_rejected(ws, toolchain):
    with pytest.raises(XaError) as exc:
        emulate.run(ws, mode="code", engine="qemu", toolchain=toolchain)
    assert exc.value.code == "bad-param"


def test_pe_target_and_engine_routing(pe32_ws, toolchain):
    assert emulate._pe_target(pe32_ws) == 32
    assert emulate._pick_engine(pe32_ws, toolchain, engine="auto", mode="pe", bits=None) == "unicorn"


def test_check_available_accepts_unicorn(toolchain):
    emulate.check_available(toolchain, engine="unicorn", mode="pe")


def test_diff_accepts_explicit_dump_flag(ws, toolchain):
    first = {"mode": "code", "code": FIXTURES / "mov_rax_42.bin", "base": 0x1000, "dump": False}

    result = emulate.diff(ws, first, dict(first), toolchain=toolchain)

    assert result["matches"] is True
    assert result["ok"] is True


def test_cli_auto_keeps_xaemu_for_x64(ws):
    from xanalyzer.cli import main

    assert (
        main(
            [
                "emu",
                "run",
                "--ws",
                str(ws.root),
                "--mode",
                "code",
                "--code",
                str(FIXTURES / "mov_rax_42.bin"),
                "--base",
                "0x1000",
            ]
        )
        == 0
    )
    record = Workspace.open(ws.root).latest("emu:run")
    assert record["tool"] == "xa-emu"


def test_cli_unicorn_pe_run(pe32_ws):
    from xanalyzer.cli import main

    assert main(["emu", "run", "--ws", str(pe32_ws.root), "--mode", "pe", "--engine", "unicorn"]) == 0
