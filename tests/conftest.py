from __future__ import annotations

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NEEDED = (
    "mov_rax_42.bin",
    "mov_eax_42.bin",
    "mov_eax_42_sse.bin",
    "ud2.bin",
    "pe-gnu-marker.exe",
    "fake_pe_vmp0.exe",
    "fake_pe_tvm0.exe",
    "pe32-synthetic.exe",
    "pe32-stdcall.exe",
    "pe32-unknown.exe",
    "pe32-unknown-cdecl.exe",
    "pe32-unknown-pop.exe",
    "pe32-unknown-noargs.exe",
    "pe32-unknown-frame.exe",
    "pe32-unknown-saved.exe",
    "pe32-unknown-tail.exe",
    "pe32-unknown-slot.exe",
    "pe32-unknown-multi.exe",
)


@pytest.fixture(scope="session", autouse=True)
def generated_fixtures():
    if not all((FIXTURES / name).is_file() for name in NEEDED):
        import make_fixtures

        assert make_fixtures.main() == 0, "fixture generation failed"
    return FIXTURES


def pe_gnu_marker() -> Path:
    return FIXTURES / "pe-gnu-marker.exe"


def thunks_exe() -> Path:
    """Upstream fast-decomp fixture used as a clean YARA baseline."""
    return (
        Path(__file__).resolve().parents[1]
        / "3rdparty"
        / "fast-decomp"
        / "crates"
        / "fd-discover"
        / "tests"
        / "fixtures"
        / "thunks.exe"
    )


def fake_pe(name: str) -> Path:
    return FIXTURES / name


def write_manifest(path: Path, stages: list[dict]) -> Path:
    manifest = {"schema": 1, "stages": stages, "sample": {"sha256": "0" * 64}}
    (path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return path


class FakeToolchain:
    """Duck-typed Toolchain for tests: fixed features, no probing."""

    def __init__(self, features=None, exe=None, settings=None):
        from types import SimpleNamespace

        self.features = features or {
            "pe_unpack_vmp": True,
            "pe_unpack_themida": True,
            "native_decompile": True,
            "emu_pe": True,
            "tvm_devirt": True,
            "android": True,
            "yara": True,
        }
        self.settings = settings or SimpleNamespace(
            unpack_timeout_sec=60,
            devirt_verify_timeout_sec=60,
            timeout_sec=60,
            tvm_python=None,
            tvm_root=None,
            tvm_msvc_bin=None,
            repo=None,
        )
        self.exe = exe

    def probe(self, force: bool = False) -> dict:
        return {}

    def path(self, name: str):
        return self.exe or f"{name}.exe"
