"""Generate deterministic fixtures used by the test suite.

Run directly: ``python tests/make_fixtures.py``.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO = Path(__file__).resolve().parents[1]
PE_GNU = REPO / "3rdparty" / "fast-decomp" / "crates" / "fd-image" / "tests" / "fixtures" / "pe-gnu.exe"

MOV_RAX_42 = bytes.fromhex("48C7C02A000000C3")
UD2 = bytes.fromhex("0F0B")
# mov rax, 0x2a; push rax; pop rax; ret  (reads and writes memory)
PUSH_POP_RAX = bytes.fromhex("48C7C02A0000005058C3")
# xor rax, rax; ret  (sets ZF, clears CF)
XOR_RAX = bytes.fromhex("4831C0C3")
MARKER = b"XA_UNIQUE_MARKER_7f3c9a1e"


def main() -> int:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "mov_rax_42.bin").write_bytes(MOV_RAX_42)
    (FIXTURES / "ud2.bin").write_bytes(UD2)
    (FIXTURES / "push_pop_rax.bin").write_bytes(PUSH_POP_RAX)
    (FIXTURES / "xor_rax.bin").write_bytes(XOR_RAX)

    if not PE_GNU.is_file():
        print(f"missing upstream fixture: {PE_GNU}", file=sys.stderr)
        return 1
    marker_exe = FIXTURES / "pe-gnu-marker.exe"
    shutil.copyfile(PE_GNU, marker_exe)
    with open(marker_exe, "ab") as fh:
        fh.write(MARKER)

    # Section-name variants: replace the 8-byte ".reloc" name in place so the
    # file stays a valid PE while triage sees the protector section.
    data = PE_GNU.read_bytes()
    for name, replacement in (("fake_pe_vmp0.exe", b".vmp0"), ("fake_pe_tvm0.exe", b".tvm0")):
        patched = data.replace(b".reloc\0\0", replacement + b"\0\0")
        if patched == data:
            print(f"could not patch .reloc for {name}", file=sys.stderr)
            return 1
        (FIXTURES / name).write_bytes(patched)

    print(f"fixtures written to {FIXTURES}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
