"""Verify integrity of converted BGI ``.sud`` saves and ``BGI.gdb``."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path
from typing import Dict

from bgi_formats import (
    EVBArchive,
    GDB_MAGIC,
    SDC_MAGIC,
    bgi_hash8,
    dcfs_decode_all,
    sdc_decompress,
)
from convert_saves import (
    SUD_HEADER_PAYLOAD_OFFSET,
    VM_CUR_SCRIPT_OFFSET,
    VM_SCRIPT_ENTRY_SIZE,
    VM_SCRIPT_TABLE_OFFSET,
)


def build_expected_hashes(game_dir: Path, evb: EVBArchive) -> Dict[str, str]:
    """Compute expected 8-byte hex hashes for every target script."""
    expected: Dict[str, str] = {}
    for p in game_dir.iterdir():
        if p.is_file() and p.name.lower() in {"main", "function", "function2"}:
            expected[p.name.lower()] = bgi_hash8(p.read_bytes()).hex()
    for key in evb.files:
        data = evb.extract(key)
        if data[:27] == b"BurikoCompiledScriptVer1.00":
            expected[key] = bgi_hash8(data).hex()
    return expected


def verify_all(game_dir: Path, target_exe: Path) -> None:
    evb = EVBArchive(target_exe)
    expected_hashes = build_expected_hashes(game_dir, evb)

    # 1. Verify BGI.gdb
    gdb_path = game_dir / "BGI.gdb"
    if gdb_path.is_file():
        gdb = sdc_decompress(gdb_path.read_bytes())
        if gdb[:16] != GDB_MAGIC:
            raise AssertionError("BGI.gdb magic mismatch")
        declared_len = struct.unpack_from("<I", gdb, 0x10)[0]
        if declared_len != len(gdb):
            raise AssertionError(
                f"BGI.gdb length field mismatch: header={declared_len}, actual={len(gdb)}"
            )
        print(f"BGI.gdb OK (uncompressed={len(gdb)} bytes)")

    # Compute expected slot-5 virtual base address (root_common base 0x234D0 + aligned len)
    root_len = len(evb.extract("root_common"))
    expected_slot5_base = 0x234D0 + ((root_len + 15) & ~15)

    # 2. Verify all .sud files
    suds = sorted((game_dir / "UserData").glob("*.sud"))
    for sud_path in suds:
        d = sud_path.read_bytes()
        # Verify valid UTF-8 header text and chapter
        txt = d[0x10:0x90].split(b"\x00", 1)[0].decode("utf-8")
        chp = d[0x90:0xE8].split(b"\x00", 1)[0].decode("utf-8")

        # Verify header script hashes
        cnt = struct.unpack_from("<I", d, 0x100)[0]
        for i in range(cnt):
            o = 0x104 + i * 40
            sn = d[o : o + 32].split(b"\x00", 1)[0].decode("latin1")
            h = d[o + 32 : o + 40].hex()
            exp = expected_hashes.get(sn.lower())
            if exp and h != exp:
                raise AssertionError(f"{sud_path.name}: header {sn} hash {h} != {exp}")

        # Verify SDC + DCFS blocks and frame script tables
        flds = struct.unpack_from("<HHIIIII", d, 0xE8)
        if flds[2] != len(d) - SUD_HEADER_PAYLOAD_OFFSET:
            raise AssertionError(f"{sud_path.name}: header payload length mismatch")

        cur = SUD_HEADER_PAYLOAD_OFFSET
        n_blocks = 0
        for idx in range(3):
            sz = flds[3 + idx]
            if (
                0 < sz < 0x1000000
                and cur + sz <= len(d)
                and d[cur : cur + 16] == SDC_MAGIC
            ):
                dcfs = sdc_decompress(d[cur : cur + sz])
                _, frames = dcfs_decode_all(dcfs)
                last = frames[-1]
                _, num_sc = struct.unpack_from("<II", last, VM_CUR_SCRIPT_OFFSET)
                for i in range(num_sc):
                    o = VM_SCRIPT_TABLE_OFFSET + i * VM_SCRIPT_ENTRY_SIZE
                    sn = last[o : o + 32].split(b"\x00", 1)[0].decode("latin1")
                    h = last[o + 32 : o + 40].hex()
                    base_a = struct.unpack_from("<I", last, o + 44)[0]
                    exp = expected_hashes.get(sn.lower())
                    if exp and h != exp:
                        raise AssertionError(
                            f"{sud_path.name} SDC[{idx}]: {sn} hash {h} != {exp}"
                        )
                    if i == 5 and base_a != expected_slot5_base:
                        raise AssertionError(
                            f"{sud_path.name} SDC[{idx}]: slot5 base {base_a:#x} != {expected_slot5_base:#x}"
                        )
                cur += sz
                n_blocks += 1

        if cur - SUD_HEADER_PAYLOAD_OFFSET != flds[6]:
            raise AssertionError(f"{sud_path.name}: dcfs_total field mismatch")

        print(f"  OK {sud_path.name:22s} blocks={n_blocks} chp={chp} txt={txt[:24]}")

    print(f"ALL {len(suds)}/{len(suds)} .sud files + BGI.gdb PASSED verification.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify converted BGI saves.")
    parser.add_argument("--game-dir", type=Path, required=True)
    parser.add_argument("--target-exe", type=Path, default=None)
    args = parser.parse_args()

    game_dir = args.game_dir.resolve()
    target_exe = args.target_exe
    if target_exe is None:
        matches = sorted(game_dir.glob("*yi-lightning*.exe"))
        if not matches:
            raise FileNotFoundError("Pass --target-exe explicitly.")
        target_exe = matches[0]

    verify_all(game_dir, target_exe)


if __name__ == "__main__":
    main()
