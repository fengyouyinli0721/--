"""Inspection utility for BGI ``.sud`` saves, ``BGI.gdb``, and EVB archives."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

from bgi_formats import (
    EVBArchive,
    SDC_MAGIC,
    dcfs_decode_all,
    sdc_decompress,
)
from convert_saves import (
    SUD_HEADER_PAYLOAD_OFFSET,
    VM_CUR_SCRIPT_OFFSET,
    VM_SCRIPT_ENTRY_SIZE,
    VM_SCRIPT_TABLE_OFFSET,
)


def inspect_sud(path: Path) -> None:
    d = path.read_bytes()
    y, m, _, day, hh, mm, ss, _ = struct.unpack_from("<8H", d, 0)
    raw_txt = d[0x10:0x90].split(b"\x00", 1)[0]
    raw_chp = d[0x90:0xE8].split(b"\x00", 1)[0]
    try:
        txt = raw_txt.decode("utf-8")
        chp = raw_chp.decode("utf-8")
        enc = "UTF-8"
    except UnicodeDecodeError:
        txt = raw_txt.decode("cp932", errors="replace")
        chp = raw_chp.decode("cp932", errors="replace")
        enc = "CP932"

    print(f"File: {path.name} ({len(d)} bytes) | {y}-{m:02d}-{day:02d} {hh:02d}:{mm:02d}:{ss:02d} | {enc}")
    print(f"  Chapter : {chp}")
    print(f"  Preview : {txt}")

    cnt = struct.unpack_from("<I", d, 0x100)[0]
    print(f"  Header Scripts ({cnt}):")
    for i in range(cnt):
        o = 0x104 + i * 40
        sn = d[o : o + 32].split(b"\x00", 1)[0].decode("latin1")
        h = d[o + 32 : o + 40].hex()
        print(f"    [{i}] {sn:18s} hash={h}")

    flds = struct.unpack_from("<HHIIIII", d, 0xE8)
    cur = SUD_HEADER_PAYLOAD_OFFSET
    for idx in range(3):
        sz = flds[3 + idx]
        if 0 < sz < 0x1000000 and cur + sz <= len(d) and d[cur : cur + 16] == SDC_MAGIC:
            dcfs = sdc_decompress(d[cur : cur + sz])
            frame_sz, frames = dcfs_decode_all(dcfs)
            last = frames[-1]
            cur_idx, num_sc = struct.unpack_from("<II", last, VM_CUR_SCRIPT_OFFSET)
            pc = struct.unpack_from("<I", last, 0x13C)[0]
            sp = struct.unpack_from("<I", last, 0x148)[0]
            print(
                f"  SDC[{idx}]: comp={sz} frames={len(frames)} frame_sz={frame_sz:#x} "
                f"last(cur_script={cur_idx}/{num_sc}, pc={pc:#x}, sp={sp:#x})"
            )
            cur += sz


def inspect_evb(path: Path) -> None:
    evb = EVBArchive(path)
    print(f"EVB Archive: {path.name} ({len(evb.files)} virtual files)")
    for _, (name, orig_sz, offset, stored_sz) in sorted(evb.files.items()):
        print(f"  {name:28s} orig={orig_sz:8d} stored={stored_sz:8d} off={offset:#x}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect BGI .sud save or EVB executable.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sud = sub.add_parser("sud", help="Inspect one or more .sud save files.")
    p_sud.add_argument("files", nargs="+", type=Path)

    p_evb = sub.add_parser("evb", help="List virtual files inside an EVB executable.")
    p_evb.add_argument("exe", type=Path)

    args = parser.parse_args()
    if args.cmd == "sud":
        for f in args.files:
            inspect_sud(f)
    elif args.cmd == "evb":
        inspect_evb(args.exe)


if __name__ == "__main__":
    main()
