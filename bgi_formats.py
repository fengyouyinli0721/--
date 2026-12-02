"""BGI / Ethornell & Enigma Virtual Box binary format codecs.

Pure Python 3 standard library implementations reverse-engineered for
BGI (Buriko General Interpreter) save migration:
- BGI 64-bit script hash (``bgi_hash8``)
- ``SDC FORMAT 1.00`` (Borland LCG stream cipher + LZSS)
- ``DCFS FORMAT 1.00`` (varint alternating copy/literal delta frame stream)
- Enigma Virtual Box (EVB) virtual filesystem reader + chunked aPLib decoder
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Dict, List, Tuple

SDC_MAGIC = b"SDC FORMAT 1.00\x00"
DCFS_MAGIC = b"DCFS FORMAT 1.00"
BGI_SCRIPT_MAGIC = b"BurikoCompiledScriptVer1.00"
GDB_MAGIC = b"BURIKO GDB 3.00\x00"


# ---------------------------------------------------------------------------
# BGI 8-byte script checksum
# ---------------------------------------------------------------------------


def bgi_hash8(data: bytes) -> bytes:
    """Compute BGI's 8-byte script integrity hash.

    Matches the routine using multiplier ``0xE9`` and four rolling checksum
    bytes (sum/xor of low hash byte, sum/xor of input byte).
    """
    h = 0
    s4 = 0
    s5 = 0
    s6 = 0
    s7 = 0
    for b in data:
        h = (h * 0xE9 + b) & 0xFFFFFFFF
        lo = h & 0xFF
        s4 = (s4 + lo) & 0xFF
        s5 = (s5 ^ lo) & 0xFF
        s6 = (s6 + b) & 0xFF
        s7 = (s7 ^ b) & 0xFF
    return struct.pack("<IBBBB", h, s4, s5, s6, s7)


# ---------------------------------------------------------------------------
# SDC FORMAT 1.00 (Borland LCG encryption + LZSS compression)
# ---------------------------------------------------------------------------


def _sdc_lcg_step(seed: int) -> Tuple[int, int]:
    """Advance BGI's 16-bit split Borland LCG PRNG by one step.

    Returns ``(new_seed, rand15)``.
    Note: The carry from ``(lo & 0xFFFF) + 1`` is intentionally NOT added to
    the upper 16 bits, matching the exact x86 machine code in the engine.
    """
    lo = (seed & 0xFFFF) * 0x4E35
    hi = ((seed >> 16) * 0x4E35 + (seed & 0xFFFF) * 0x015A + (lo >> 16)) & 0xFFFFFFFF
    rand15 = hi & 0x7FFF
    new_seed = (((lo & 0xFFFF) + 1) + ((hi & 0xFFFF) << 16)) & 0xFFFFFFFF
    return new_seed, rand15


def sdc_decompress(blob: bytes) -> bytes:
    """Decrypt, verify checksums, and LZSS-decompress an ``SDC FORMAT 1.00`` block."""
    if len(blob) < 32 or blob[:16] != SDC_MAGIC:
        raise ValueError("Invalid SDC FORMAT 1.00 header")

    key, comp_sz, uncomp_sz, exp_sum16, exp_xor16 = struct.unpack_from("<IIIHH", blob, 16)
    enc = blob[32 : 32 + comp_sz]
    if len(enc) != comp_sz:
        raise ValueError(f"Truncated SDC payload: expected {comp_sz}, got {len(enc)}")

    seed = key
    dec = bytearray(comp_sz)
    sum16 = 0
    xor16 = 0
    for i, b in enumerate(enc):
        seed, r = _sdc_lcg_step(seed)
        dec[i] = (b - (r & 0xFF)) & 0xFF
        sum16 = (sum16 + b) & 0xFFFF
        xor16 = (xor16 ^ b) & 0xFFFF

    if sum16 != exp_sum16 or xor16 != exp_xor16:
        raise ValueError(
            f"SDC checksum mismatch: got sum={sum16:#x} xor={xor16:#x}, "
            f"expected sum={exp_sum16:#x} xor={exp_xor16:#x}"
        )

    out = bytearray()
    i = 0
    while i < comp_sz:
        c = dec[i]
        if c & 0x80:
            length = ((c >> 3) & 0xF) + 2
            dist = (((c & 7) << 8) | dec[i + 1]) + 2
            i += 2
            for _ in range(length):
                out.append(out[-dist])
        else:
            length = c + 1
            out.extend(dec[i + 1 : i + 1 + length])
            i += 1 + length

    if len(out) != uncomp_sz:
        raise ValueError(f"SDC decompressed size mismatch: {len(out)} != {uncomp_sz}")
    return bytes(out)


def sdc_compress(raw: bytes, key: int = 0x0123, verify: bool = True) -> bytes:
    """LZSS-compress and encrypt raw bytes into an ``SDC FORMAT 1.00`` block."""
    n = len(raw)
    comp = bytearray()
    lit_start = 0
    i = 0
    ht: Dict[int, int] = {}

    def flush_lits(end: int) -> None:
        nonlocal lit_start
        while lit_start < end:
            chunk = min(128, end - lit_start)
            comp.append(chunk - 1)
            comp.extend(raw[lit_start : lit_start + chunk])
            lit_start += chunk

    while i < n:
        best_len = 0
        best_dist = 0
        if i + 2 <= n:
            k2 = (raw[i] << 8) | raw[i + 1]
            if i >= 2 and raw[i] == raw[i - 2] and raw[i + 1] == raw[i - 1]:
                m = 2
                lim = min(17, n - i)
                while m < lim and raw[i + m] == raw[i + m - 2]:
                    m += 1
                if m >= 3:
                    best_len, best_dist = m, 2
            if best_len < 17:
                prev = ht.get(k2, -1)
                if prev != -1:
                    dist = i - prev
                    if 2 <= dist <= 2049:
                        m = 2
                        lim = min(17, n - i)
                        while m < lim and raw[i + m] == raw[prev + m]:
                            m += 1
                        if m > best_len and m >= 3:
                            best_len, best_dist = m, dist
            ht[k2] = i

        if best_len >= 3:
            flush_lits(i)
            d = best_dist - 2
            l = best_len - 2
            comp.append(0x80 | (l << 3) | (d >> 8))
            comp.append(d & 0xFF)
            for j in range(i + 1, min(i + best_len, n - 1)):
                ht[(raw[j] << 8) | raw[j + 1]] = j
            i += best_len
            lit_start = i
        else:
            i += 1
    flush_lits(n)

    comp_sz = len(comp)
    enc = bytearray(comp_sz)
    seed = key & 0xFFFF
    sum16 = 0
    xor16 = 0
    for idx, b in enumerate(comp):
        seed, r = _sdc_lcg_step(seed)
        eb = (b + (r & 0xFF)) & 0xFF
        enc[idx] = eb
        sum16 = (sum16 + eb) & 0xFFFF
        xor16 = (xor16 ^ eb) & 0xFFFF

    hdr = SDC_MAGIC + struct.pack("<IIIHH", key & 0xFFFF, comp_sz, n, sum16, xor16)
    res = hdr + bytes(enc)
    if verify and sdc_decompress(res) != raw:
        raise RuntimeError("SDC round-trip verification failed")
    return res


# ---------------------------------------------------------------------------
# DCFS FORMAT 1.00 (Delta-Compressed Frame Stream)
# ---------------------------------------------------------------------------


def dcfs_decode_all(dcfs: bytes) -> Tuple[int, List[bytes]]:
    """Decode a ``DCFS FORMAT 1.00`` buffer into ``(frame_size, [frame0, ...])``."""
    if len(dcfs) < 24 or dcfs[:16] != DCFS_MAGIC:
        raise ValueError("Invalid DCFS FORMAT 1.00 header")

    frame_sz, frame_cnt = struct.unpack_from("<II", dcfs, 16)
    if frame_cnt == 0:
        return frame_sz, []

    frames: List[bytearray] = [bytearray(dcfs[24 : 24 + frame_sz])]
    pos = 24 + frame_sz
    for _ in range(1, frame_cnt):
        prev = frames[-1]
        cur = bytearray(frame_sz)
        dst = 0
        is_lit = 0
        while dst < frame_sz:
            val = 0
            shift = 0
            while True:
                b = dcfs[pos]
                pos += 1
                val |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            if is_lit == 0:
                if val:
                    cur[dst : dst + val] = prev[dst : dst + val]
            else:
                if val:
                    cur[dst : dst + val] = dcfs[pos : pos + val]
                    pos += val
            dst += val
            is_lit ^= 1
        if dst != frame_sz:
            raise ValueError(f"DCFS frame overflow: {dst} != {frame_sz}")
        frames.append(cur)

    if pos != len(dcfs):
        raise ValueError(f"DCFS trailing bytes: consumed {pos} of {len(dcfs)}")
    return frame_sz, [bytes(fr) for fr in frames]


def dcfs_encode_all(frame_sz: int, frames: List[bytes], verify: bool = True) -> bytes:
    """Encode fixed-size VM snapshot frames into a ``DCFS FORMAT 1.00`` stream."""
    if not frames:
        raise ValueError("Cannot encode empty frame list")

    out = bytearray(DCFS_MAGIC)
    out.extend(struct.pack("<II", frame_sz, len(frames)))
    out.extend(frames[0])

    def put_varint(v: int) -> None:
        while v >= 0x80:
            out.append((v & 0x7F) | 0x80)
            v >>= 7
        out.append(v)

    for fi in range(1, len(frames)):
        prev = frames[fi - 1]
        cur = frames[fi]
        i = 0
        is_lit = 0
        while i < frame_sz:
            if is_lit == 0:
                start = i
                while i < frame_sz and cur[i] == prev[i]:
                    i += 1
                put_varint(i - start)
            else:
                start = i
                while i < frame_sz and cur[i] != prev[i]:
                    i += 1
                put_varint(i - start)
                out.extend(cur[start:i])
            is_lit ^= 1

    res = bytes(out)
    if verify:
        fs2, fr2 = dcfs_decode_all(res)
        if fs2 != frame_sz or fr2 != frames:
            raise RuntimeError("DCFS round-trip verification failed")
    return res


# ---------------------------------------------------------------------------
# aPLib decompression + Enigma Virtual Box (EVB) virtual filesystem reader
# ---------------------------------------------------------------------------


def aplib_decompress(src: bytes) -> bytes:
    """Pure-Python aPLib decompressor (used by Enigma Virtual Box)."""
    out = bytearray()
    pos = 0
    tag = 0
    bitcount = 0

    def getbit() -> int:
        nonlocal pos, tag, bitcount
        if bitcount == 0:
            tag = src[pos]
            pos += 1
            bitcount = 8
        bit = (tag >> 7) & 1
        tag = (tag << 1) & 0xFF
        bitcount -= 1
        return bit

    def getgamma() -> int:
        res = 1
        while True:
            res = (res << 1) | getbit()
            if not getbit():
                break
        return res

    out.append(src[pos])
    pos += 1
    lwm = 0
    r0 = 0
    while pos < len(src):
        if getbit():
            if getbit():
                if getbit():
                    offs = 0
                    for _ in range(4):
                        offs = (offs << 1) | getbit()
                    out.append(out[-offs] if offs else 0)
                    lwm = 0
                else:
                    b = src[pos]
                    pos += 1
                    length = 2 + (b & 1)
                    offs = b >> 1
                    if offs == 0:
                        break
                    for _ in range(length):
                        out.append(out[-offs])
                    r0 = offs
                    lwm = 1
            else:
                offs = getgamma()
                if lwm == 0 and offs == 2:
                    offs = r0
                    length = getgamma()
                    for _ in range(length):
                        out.append(out[-offs])
                else:
                    offs -= 3 if lwm == 0 else 2
                    offs = (offs << 8) | src[pos]
                    pos += 1
                    length = getgamma()
                    if offs >= 32000:
                        length += 1
                    if offs >= 1280:
                        length += 1
                    if offs < 128:
                        length += 2
                    for _ in range(length):
                        out.append(out[-offs])
                    r0 = offs
                lwm = 1
        else:
            out.append(src[pos])
            pos += 1
            lwm = 0
    return bytes(out)


class EVBArchive:
    """Read virtual files packed inside an Enigma Virtual Box executable."""

    def __init__(self, exe_path: Path | str) -> None:
        self.exe_path = Path(exe_path)
        self._data = self.exe_path.read_bytes()
        evb_off = self._data.find(b"EVB\x00")
        if evb_off == -1:
            raise ValueError(f"EVB signature not found in {self.exe_path}")

        hdr_size = struct.unpack_from("<I", self._data, evb_off + 0x40)[0]
        self._data_start = evb_off + 0x40 + 4 + hdr_size
        self.files: Dict[str, Tuple[str, int, int, int]] = {}
        self._parse_table(evb_off + 0x53, self._data_start)

    def _parse_table(self, start: int, end_limit: int) -> None:
        pos = start
        data = self._data
        while pos < end_limit - 4:
            pos += 12  # node_id, parent/flags, child_count
            end = pos
            while end + 1 < end_limit and data[end : end + 2] != b"\x00\x00":
                end += 2
            name = data[pos:end].decode("utf-16le")
            pos = end + 2
            ntype = data[pos]
            pos += 1
            if ntype == 3:  # directory
                pos += 29
            elif ntype == 2:  # file
                _, orig_size = struct.unpack_from("<HQ", data, pos)
                offset, stored_size = struct.unpack_from("<QQ", data, pos + 41)
                pos += 57
                self.files[name.lower()] = (name, orig_size, offset, stored_size)
            else:
                raise ValueError(f"Unexpected EVB node type {ntype} at {pos - 1:#x}")

    def has_file(self, name: str) -> bool:
        return name.lower() in self.files

    def extract(self, name: str) -> bytes:
        _, orig_size, offset, stored_size = self.files[name.lower()]
        blob = self._data[self._data_start + offset : self._data_start + offset + stored_size]
        if stored_size == orig_size:
            return blob
        tbl_sz = struct.unpack_from("<I", blob, 0)[0]
        if tbl_sz == 12:
            csize = struct.unpack_from("<I", blob, 8)[0]
            out = aplib_decompress(blob[12 : 12 + csize])
        else:
            buf = bytearray()
            p = 4
            cur = tbl_sz
            while p + 8 <= tbl_sz:
                _, csize = struct.unpack_from("<II", blob, p)
                buf.extend(aplib_decompress(blob[cur : cur + csize]))
                cur += csize
                p += 12
            out = bytes(buf)
        if len(out) != orig_size:
            raise ValueError(f"EVB extract size mismatch for {name}: {len(out)} != {orig_size}")
        return out
