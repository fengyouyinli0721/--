"""Convert BGI/Ethornell saves from Shift-JIS+UIF patch to EVB+UTF-8 patch.

Specifically built and verified for migrating *Lovepical Poppy!*
(ラブピカルポッピー！) saves from the Claude-3/Crack patch (loose CP932 +
``uif_config.json`` scripts) to the ``yi-lightning`` patch (Enigma Virtual Box
packed UTF-8 scripts), while keeping the logic general enough for similar BGI
script-retranslation migrations.
"""

from __future__ import annotations

import argparse
import datetime
import json
import shutil
import struct
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from bgi_formats import (
    BGI_SCRIPT_MAGIC,
    EVBArchive,
    GDB_MAGIC,
    SDC_MAGIC,
    bgi_hash8,
    dcfs_decode_all,
    dcfs_encode_all,
    sdc_compress,
    sdc_decompress,
)

# Exact UTF-8 heroine display names used in yi-lightning's VM state
DEFAULT_HEROINES_UTF8: List[bytes] = [
    "希未".encode("utf-8"),
    "凉花".encode("utf-8"),
    "美卯".encode("utf-8"),
    "珠祈".encode("utf-8"),
    "和纱".encode("utf-8"),
    "绫子".encode("utf-8"),
]

# Fixed layout constants inside LovepicalPoppy *.sud files and VM frames
SUD_HEADER_PAYLOAD_OFFSET = 0x2AF0C
VM_CUR_SCRIPT_OFFSET = 0x665C
VM_SCRIPT_TABLE_OFFSET = 0x6664
VM_SCRIPT_ENTRY_SIZE = 56
VM_CHAPTER_OFFSETS = (0x0090, 0x32774)
VM_BACKLOG_OFFSET = 0x2D540
VM_HEROINE_TABLE_OFFSET = 0x2EF18
VM_HEROINE_STRIDE = 0x64


def load_uif_translation_table(uif_config_path: Optional[Path]) -> Dict[int, int]:
    """Load character substitution table from ``uif_config.json`` if present."""
    if not uif_config_path or not uif_config_path.is_file():
        return {}
    cfg = json.loads(uif_config_path.read_text(encoding="utf-8"))
    cs = cfg.get("character_substitution", {})
    if not cs.get("enable"):
        return {}
    src = cs.get("source_characters", "")
    dst = cs.get("target_characters", "")
    if len(src) != len(dst):
        raise ValueError("uif_config.json source_characters/target_characters length mismatch")
    return str.maketrans(src, dst)


def crack_bytes_to_utf8(raw: bytes, uif_map: Dict[int, int]) -> bytes:
    """Decode CP932 + UIF-substituted bytes into clean UTF-8."""
    if not raw:
        return b""
    text = raw.decode("cp932", errors="replace").translate(uif_map)
    text = text.replace("チャプター", "章节").replace("プロローグ", "序章")
    return text.encode("utf-8")


def truncate_utf8_bytes(data: bytes, max_bytes: int) -> bytes:
    """Truncate a UTF-8 byte string cleanly on a character boundary."""
    if len(data) <= max_bytes:
        return data
    cut = data[:max_bytes]
    while cut and (cut[-1] & 0xC0) == 0x80:
        cut = cut[:-1]
    if cut and (cut[-1] & 0x80):
        # Drop incomplete multi-byte leader
        cut = cut[:-1]
    return cut


class ScriptMapper:
    """Compares loose source scripts against EVB target scripts and maps offsets."""

    def __init__(self, game_dir: Path, evb: EVBArchive) -> None:
        self.game_dir = game_dir
        self.evb = evb
        self._loose = {
            p.name.lower(): p for p in game_dir.iterdir() if p.is_file()
        }
        self._cache: Dict[str, dict] = {}

    def get(self, name: str) -> dict:
        key = name.lower()
        if key in self._cache:
            return self._cache[key]

        if self.evb.has_file(key) and key in self._loose:
            d_target = self.evb.extract(key)
            d_source = self._loose[key].read_bytes()
            if d_target[:27] == BGI_SCRIPT_MAGIC and d_source[:27] == BGI_SCRIPT_MAGIC:
                info = self._build_pair_info(d_source, d_target)
                self._cache[key] = info
                return info

        if key in self._loose:
            d = self._loose[key].read_bytes()
            hdr = (
                0x1C + struct.unpack_from("<I", d, 0x1C)[0]
                if d[:27] == BGI_SCRIPT_MAGIC
                else 0
            )
            info = {
                "changed": False,
                "src_len": len(d),
                "dst_len": len(d),
                "src_aligned": (len(d) + 15) & ~15,
                "dst_aligned": (len(d) + 15) & ~15,
                "hdr": hdr,
                "code_end": len(d),
                "str_map": {},
                "src_hash": bgi_hash8(d),
                "dst_hash": bgi_hash8(d),
            }
            self._cache[key] = info
            return info

        # Built-in / archive-resident script (e.g. framework._bs): identical in both builds
        info = {
            "changed": False,
            "src_len": 0,
            "dst_len": 0,
            "src_aligned": 0,
            "dst_aligned": 0,
            "hdr": 0,
            "code_end": 0,
            "str_map": {},
        }
        self._cache[key] = info
        return info

    @staticmethod
    def _build_pair_info(d_src: bytes, d_dst: bytes) -> dict:
        hdr = 0x1C + struct.unpack_from("<I", d_src, 0x1C)[0]
        # Locate start of string section where 3 consecutive dwords diverge
        rough = min(len(d_src), len(d_dst))
        for off in range(hdr, rough - 12, 4):
            if (
                d_src[off : off + 4] != d_dst[off : off + 4]
                and d_src[off + 4 : off + 8] != d_dst[off + 4 : off + 8]
                and d_src[off + 8 : off + 12] != d_dst[off + 8 : off + 12]
            ):
                rough = off
                break

        # Build exact 1-to-1 string offset mapping via every op=3 (push_str) instruction
        str_map: Dict[int, int] = {}
        min_str = len(d_src)
        for off in range(hdr, rough, 4):
            if struct.unpack_from("<I", d_src, off)[0] == 3 and off + 4 < rough:
                v1 = struct.unpack_from("<I", d_src, off + 4)[0]
                v2 = struct.unpack_from("<I", d_dst, off + 4)[0]
                if rough - 0x400 <= hdr + v1 < len(d_src) and hdr + v2 < len(d_dst):
                    str_map[hdr + v1] = hdr + v2
                    if hdr + v1 < min_str:
                        min_str = hdr + v1

        return {
            "changed": True,
            "src_len": len(d_src),
            "dst_len": len(d_dst),
            "src_aligned": (len(d_src) + 15) & ~15,
            "dst_aligned": (len(d_dst) + 15) & ~15,
            "hdr": hdr,
            "code_end": min_str,
            "str_map": str_map,
            "src_hash": bgi_hash8(d_src),
            "dst_hash": bgi_hash8(d_dst),
        }


def convert_vm_frame(
    fr_bytes: bytes,
    mapper: ScriptMapper,
    uif_map: Dict[int, int],
    heroines_utf8: List[bytes],
) -> bytes:
    """Migrate a single decompressed BGI VM snapshot frame."""
    fr = bytearray(fr_bytes)
    _, num_sc = struct.unpack_from("<II", fr, VM_CUR_SCRIPT_OFFSET)

    # 1. Update script table hashes and 16-byte-aligned virtual base addresses
    old_slots = []
    cur_new_base = 0
    for i in range(num_sc):
        o = VM_SCRIPT_TABLE_OFFSET + i * VM_SCRIPT_ENTRY_SIZE
        name = fr[o : o + 32].split(b"\x00", 1)[0].decode("latin1")
        old_hash = bytes(fr[o + 32 : o + 40])
        _, old_base, old_code, _ = struct.unpack_from("<IIII", fr, o + 40)
        hdr_delta = old_code - old_base
        info = mapper.get(name)

        if i <= 3:
            new_base = old_base
            cur_new_base = old_base + info["dst_aligned"]
        else:
            new_base = old_base if i == 4 else cur_new_base
            cur_new_base = new_base + info["dst_aligned"]

        new_code = new_base + hdr_delta
        new_hash = info["dst_hash"] if info["changed"] else old_hash
        fr[o + 32 : o + 40] = new_hash
        struct.pack_into("<II", fr, o + 44, new_base, new_code)
        old_slots.append((old_base, old_base + info["src_len"], new_base, info))

    def remap_addr(val: int) -> int:
        tag = 0
        v = val
        if 0x70000000 <= v < 0x70200000:
            tag = 0x70000000
            v &= 0x0FFFFFFF
        if not (0x234D0 <= v < 0x150000):
            return val
        for ob0, ob1, nb0, info in old_slots:
            if ob0 <= v < ob1:
                rel = v - ob0
                if rel < info["code_end"]:
                    return tag | (nb0 + rel)
                if rel in info["str_map"]:
                    return tag | (nb0 + info["str_map"][rel])
                return tag | (nb0 + rel)
        return val

    # 2. Remap VM registers (source path, PC), data stack, and call/arg stack
    ptr_offs = (
        [0xEC, 0xF0, 0x13C, 0x140, 0x144]
        + list(range(0x150, 0x550, 4))
        + list(range(0x560, 0x700, 4))
    )
    for off in ptr_offs:
        old_v = struct.unpack_from("<I", fr, off)[0]
        new_v = remap_addr(old_v)
        if new_v != old_v:
            struct.pack_into("<I", fr, off, new_v)

    # 3. Convert chapter titles to UTF-8
    for toff in VM_CHAPTER_OFFSETS:
        raw_t = bytes(fr[toff : toff + 88]).split(b"\x00", 1)[0]
        if raw_t:
            u8 = truncate_utf8_bytes(crack_bytes_to_utf8(raw_t, uif_map), 87)
            fr[toff : toff + 88] = u8 + b"\x00" * (88 - len(u8))

    # 4. Convert backlog dialogue buffer (speaker\0line\0voice_id\0)
    bl_len = struct.unpack_from("<I", fr, VM_BACKLOG_OFFSET)[0]
    if 0 < bl_len < 0x800:
        bl_raw = bytes(fr[VM_BACKLOG_OFFSET + 4 : VM_BACKLOG_OFFSET + 4 + bl_len])
        new_parts = []
        for part in bl_raw.split(b"\x00"):
            if not part or all(32 <= b < 127 for b in part):
                new_parts.append(part)
            else:
                new_parts.append(crack_bytes_to_utf8(part, uif_map))
        new_bl = b"\x00".join(new_parts)
        if len(new_bl) < 0x7F0:
            struct.pack_into("<I", fr, VM_BACKLOG_OFFSET, len(new_bl))
            span = max(bl_len, len(new_bl))
            fr[VM_BACKLOG_OFFSET + 4 : VM_BACKLOG_OFFSET + 4 + span] = new_bl + b"\x00" * (
                span - len(new_bl)
            )

    # 5. Update heroine display names
    for i, hname in enumerate(heroines_utf8):
        o = VM_HEROINE_TABLE_OFFSET + i * VM_HEROINE_STRIDE
        if any(fr[o + 4 : o + 24]):
            fr[o + 4 : o + 36] = hname + b"\x00" * (32 - len(hname))

    return bytes(fr)


def convert_sud_file(
    sud_path: Path,
    mapper: ScriptMapper,
    uif_map: Dict[int, int],
    target_root_hash: bytes,
    dry_run: bool = False,
) -> Optional[Tuple[int, int]]:
    """Convert a single ``.sud`` save file in place.

    Returns ``None`` if the save already targets the destination build,
    otherwise returns ``(old_size, new_size)``.
    """
    orig = sud_path.read_bytes()
    if target_root_hash in orig[:0x300]:
        return None

    d = bytearray(orig)

    # Header preview text (0x10..0x90) & chapter title (0x90..0xe8)
    raw_txt = bytes(d[0x10:0x90]).split(b"\x00", 1)[0]
    if raw_txt:
        u8 = truncate_utf8_bytes(crack_bytes_to_utf8(raw_txt, uif_map), 127)
        d[0x10:0x90] = u8 + b"\x00" * (128 - len(u8))

    raw_chp = bytes(d[0x90:0xE8]).split(b"\x00", 1)[0]
    if raw_chp:
        u8 = truncate_utf8_bytes(crack_bytes_to_utf8(raw_chp, uif_map), 87)
        d[0x90:0xE8] = u8 + b"\x00" * (88 - len(u8))

    # Header script hash table (0x100..)
    cnt = struct.unpack_from("<I", d, 0x100)[0]
    for i in range(cnt):
        o = 0x104 + i * 40
        sname = bytes(d[o : o + 32]).split(b"\x00", 1)[0].decode("latin1")
        info = mapper.get(sname)
        if info["changed"]:
            d[o + 32 : o + 40] = info["dst_hash"]

    # Re-encode up to 3 DCFS-wrapped SDC blocks
    flds = list(struct.unpack_from("<HHIIIII", d, 0xE8))
    cur = SUD_HEADER_PAYLOAD_OFFSET
    new_sdcs: List[bytes] = []
    new_szs = list(flds[3:6])
    for idx in range(3):
        sz = flds[3 + idx]
        if (
            0 < sz < 0x1000000
            and cur + sz <= len(d)
            and d[cur : cur + 16] == SDC_MAGIC
        ):
            orig_key = struct.unpack_from("<I", d, cur + 16)[0]
            dcfs = sdc_decompress(bytes(d[cur : cur + sz]))
            frame_sz, frames = dcfs_decode_all(dcfs)
            conv_frames = [
                convert_vm_frame(fr, mapper, uif_map, DEFAULT_HEROINES_UTF8)
                for fr in frames
            ]
            new_dcfs = dcfs_encode_all(frame_sz, conv_frames)
            new_sdc = sdc_compress(new_dcfs, key=orig_key)
            new_sdcs.append(new_sdc)
            new_szs[idx] = len(new_sdc)
            cur += sz

    tail = bytes(d[cur:])  # 4-byte length + optional SDC[3] asset cache
    dcfs_total = sum(len(x) for x in new_sdcs)
    total_payload = dcfs_total + len(tail)
    struct.pack_into(
        "<IIIII", d, 0xEC, total_payload, new_szs[0], new_szs[1], new_szs[2], dcfs_total
    )

    out_bytes = bytes(d[:SUD_HEADER_PAYLOAD_OFFSET]) + b"".join(new_sdcs) + tail
    if not dry_run:
        sud_path.write_bytes(out_bytes)
    return len(orig), len(out_bytes)


def convert_gdb_file(
    gdb_path: Path,
    mapper: ScriptMapper,
    dry_run: bool = False,
) -> Tuple[int, int, List[Tuple[str, int, int]]]:
    """Synchronize script read-bitmap sizes in ``BGI.gdb`` to target scripts."""
    gdb_raw = gdb_path.read_bytes()
    gdb_key = struct.unpack_from("<I", gdb_raw, 16)[0]
    gdb = sdc_decompress(gdb_raw)
    if gdb[:16] != GDB_MAGIC:
        raise ValueError("Invalid BURIKO GDB 3.00 header")

    # Locate the read-bitmap section after the 1MB global flag/asset area
    # Scan backwards from the end isn't needed: bitmap records begin right after
    # the zero-padded asset string table (typically around 0x105000..0x107000).
    idx_bm = -1
    for anchor in (b"005_com03\x00", b"001_prologue_01\x00", b"root_common\x00"):
        pos_try = gdb.find(anchor, 0x105000)
        if pos_try != -1:
            # Verify this is a bitmap entry: followed by uint32 size and 0xFF/0x00 bitmap bytes
            # Walk back over earlier zero bytes only if anchor is the first entry
            if gdb[pos_try - 16 : pos_try] == b"\x00" * 16:
                idx_bm = pos_try
                break
    if idx_bm == -1:
        raise ValueError("Could not locate read-bitmap table in BGI.gdb")

    prefix = gdb[:idx_bm]
    pos = idx_bm
    new_bm = bytearray()
    updated: List[Tuple[str, int, int]] = []

    while pos < len(gdb):
        nul = gdb.find(b"\x00", pos)
        if nul == -1:
            break
        name = gdb[pos:nul].decode("latin1")
        old_body_sz = struct.unpack_from("<I", gdb, nul + 1)[0]
        old_bmap_len = (old_body_sz + 7) // 8
        old_bmap = gdb[nul + 5 : nul + 5 + old_bmap_len]
        pos = nul + 5 + old_bmap_len

        info = mapper.get(name)
        if info["changed"]:
            new_body_sz = info["dst_len"] - info["hdr"]
            new_bmap_len = (new_body_sz + 7) // 8
            if new_body_sz != old_body_sz:
                if new_bmap_len >= old_bmap_len:
                    bmap = old_bmap + b"\x00" * (new_bmap_len - old_bmap_len)
                else:
                    bmap = old_bmap[:new_bmap_len]
                updated.append((name, old_body_sz, new_body_sz))
            else:
                bmap = old_bmap
            new_bm.extend(name.encode("latin1") + b"\x00" + struct.pack("<I", new_body_sz) + bmap)
        else:
            new_bm.extend(name.encode("latin1") + b"\x00" + struct.pack("<I", old_body_sz) + old_bmap)

    new_gdb = bytearray(prefix) + new_bm
    struct.pack_into("<I", new_gdb, 0x10, len(new_gdb))
    new_gdb_sdc = sdc_compress(bytes(new_gdb), key=gdb_key)
    if not dry_run:
        gdb_path.write_bytes(new_gdb_sdc)
    return len(gdb), len(new_gdb), updated


def backup_saves(game_dir: Path) -> Path:
    """Create a timestamped backup of ``BGI.gdb``, ``BGI.edb``, and ``UserData/*.sud``."""
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    bak_dir = game_dir / f"存档备份_转换前_{ts}"
    (bak_dir / "UserData").mkdir(parents=True, exist_ok=True)
    for fn in ("BGI.gdb", "BGI.edb"):
        src = game_dir / fn
        if src.is_file():
            shutil.copy2(src, bak_dir / fn)
    user_data = game_dir / "UserData"
    if user_data.is_dir():
        for sud in sorted(user_data.glob("*.sud")):
            shutil.copy2(sud, bak_dir / "UserData" / sud.name)
    return bak_dir


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert BGI saves from Crack/UIF patch to EVB/UTF-8 patch."
    )
    parser.add_argument(
        "--game-dir",
        type=Path,
        required=True,
        help="Path to the game directory containing UserData/, BGI.gdb, and loose scripts.",
    )
    parser.add_argument(
        "--target-exe",
        type=Path,
        default=None,
        help="Path to the EVB-packed target executable (default: auto-detect *yi-lightning*.exe in game-dir).",
    )
    parser.add_argument(
        "--uif-config",
        type=Path,
        default=None,
        help="Path to uif_config.json (default: <game-dir>/uif_config.json).",
    )
    parser.add_argument(
        "--no-backup",
        action="store_true",
        help="Skip creating a pre-conversion backup folder.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run full conversion and round-trip checks in memory without writing files.",
    )
    args = parser.parse_args()

    game_dir: Path = args.game_dir.resolve()
    target_exe = args.target_exe
    if target_exe is None:
        matches = sorted(game_dir.glob("*yi-lightning*.exe"))
        if not matches:
            raise FileNotFoundError(
                "Could not auto-detect target EVB executable; pass --target-exe explicitly."
            )
        target_exe = matches[0]

    uif_path = args.uif_config or (game_dir / "uif_config.json")
    uif_map = load_uif_translation_table(uif_path)

    if not args.dry_run and not args.no_backup:
        bak = backup_saves(game_dir)
        print(f"Backed up original saves to: {bak}")

    evb = EVBArchive(target_exe)
    mapper = ScriptMapper(game_dir, evb)
    root_info = mapper.get("root_common")
    if not root_info.get("changed"):
        raise RuntimeError("Target EVB does not contain an updated root_common script")
    target_root_hash = root_info["dst_hash"]

    converted = 0
    skipped: List[str] = []
    for sud in sorted((game_dir / "UserData").glob("*.sud")):
        res = convert_sud_file(sud, mapper, uif_map, target_root_hash, dry_run=args.dry_run)
        if res is None:
            skipped.append(sud.name)
        else:
            converted += 1
            old_sz, new_sz = res
            tag = "[DRY-RUN] " if args.dry_run else ""
            print(f"  {tag}Converted {sud.name}: {old_sz} -> {new_sz} bytes")

    print(
        f"Done .sud saves: converted={converted}, skipped_already_target={len(skipped)} {skipped}"
    )

    gdb_path = game_dir / "BGI.gdb"
    if gdb_path.is_file():
        old_len, new_len, updated = convert_gdb_file(gdb_path, mapper, dry_run=args.dry_run)
        tag = "[DRY-RUN] " if args.dry_run else ""
        print(f"{tag}Converted BGI.gdb: {old_len} -> {new_len} bytes (uncompressed)")
        print(f"  Updated script bitmaps: {updated}")


if __name__ == "__main__":
    main()
