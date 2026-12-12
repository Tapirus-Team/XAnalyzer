"""Pipeline orchestration over a real fixture workspace."""

from __future__ import annotations

from conftest import pe_gnu_marker
from xanalyzer import pipeline, report
from xanalyzer.workspace import Workspace


def test_native_profile_runs_the_chain(tmp_path):
    result = pipeline.run(pe_gnu_marker(), profile="native", ws_root=tmp_path)

    assert result["exit_code"] == 0, result
    assert result["stopped_at"] is None
    assert result["stages_run"] == [
        "triage",
        "decompile:open",
        "strings",
        "yara:suggest",
        "yara:compile",
        "yara:validate",
        "report",
    ]

    ws = Workspace.open(result["ws"])
    assert ws.latest("report")["verification"]["result"] == "pass"
    assert ws.latest("yara:validate")["verification"]["result"] == "pass"
    text = ws.artifact_path(report.REPORT_REL).read_text(encoding="utf-8")
    assert "E-001" in text
    assert "protection" in text.lower()


def test_auto_profile_follows_the_route(tmp_path):
    result = pipeline.run(pe_gnu_marker(), profile="auto", ws_root=tmp_path)

    assert result["exit_code"] == 0, result
    assert result["stopped_at"] is None
    assert "decompile:open" in result["stages_run"]
    assert "yara:validate" in result["stages_run"]
    ws = Workspace.open(result["ws"])
    assert ws.latest("report") is not None


def test_profile_applies_allows_an_unknown_packer_family():
    generic = {
        "recommended_route": "unsupported",
        "candidates": [{"name": "generic-packer", "confidence": "high"}],
    }
    assert pipeline._profile_applies("vmp", generic) is True
    assert pipeline._profile_applies("themida", generic) is True
    assert pipeline._profile_applies("apk", generic) is False

    upx = {"recommended_route": "unsupported", "candidates": [{"name": "upx", "confidence": "high"}]}
    assert pipeline._profile_applies("vmp", upx) is False

    native = {"recommended_route": "native-x64", "candidates": []}
    assert pipeline._profile_applies("vmp", native) is False
    assert pipeline._profile_applies("native", native) is True


def test_wrong_profile_stops_without_failing(tmp_path):
    result = pipeline.run(pe_gnu_marker(), profile="vmp", ws_root=tmp_path)

    assert result["stopped_at"] == "wrong_profile"
    assert result["exit_code"] == 0
    assert "unpack:vmp" not in result["stages_run"]
    ws = Workspace.open(result["ws"])
    assert ws.latest(report.STAGE_REPORT) is not None
