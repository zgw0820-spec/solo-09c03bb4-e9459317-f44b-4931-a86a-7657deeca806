"""GPT 头部 / 分区项表核验，分别按 512 B 与 4 KiB 扇区规格。

判定规则（对应需求）：

* 每个规格独立检查“主 GPT 头 + 分区项表 + 各自的 CRC32”，结果只有三类：
    valid        有效
    invalid      无效（已读到明确证据表明结构或 CRC 不符）
    unverifiable 无法核实（DONT_CARE 造成所需字节缺失，或分区项表超出
                 本工具支持范围）
* DONT_CARE 造成的缺失只意味着“读不到”，不能据此判无效；但若已有足够
  字节确凿证明不符（例如签名错误、current_lba 不为 1），仍判无效。
* 只有“一种规格有效、另一种确认无效”时才推荐扇区规格，并列出分区名与
  字节范围；两种都有效提示歧义；任一无法核实或两种都无效不给结论。

分区项表支持最多 128 项、每项 128 字节（即 16 KiB）。声明更多项、每项
更大、或表超出逻辑镜像时，该规格为“无法核实”，不判无效。

所有读取都通过 SparseImage.read_range()，只读取头部所需字节与分区项表，
不展开整个逻辑镜像、不分配超过读取量的缓冲区、不写临时文件。
CRC32 使用 zlib/IEEE 802.3（与 GPT 规范一致）。
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from typing import Optional

from . import sparse as sp

GPT_SIGNATURE = b"EFI PART"
GPT_HEADER_BYTES = 92
ENTRY_SIZE_SUPPORTED = 128
MAX_SUPPORTED_ENTRIES = 128
MAX_TABLE_BYTES = MAX_SUPPORTED_ENTRIES * ENTRY_SIZE_SUPPORTED   # 16 KiB

VALID = "valid"
INVALID = "invalid"
UNVERIFIABLE = "unverifiable"

SECTOR_SIZES = (512, 4096)
SECTOR_LABELS = {512: "512 B 扇区", 4096: "4 KiB 扇区"}


@dataclass
class CheckFlag:
    name: str
    status: str                     # pass | fail | unknown
    reason: Optional[str] = None


@dataclass
class SectorCheck:
    sector_size: int
    status: str = UNVERIFIABLE
    reason: str = ""
    header: Optional[dict] = None
    table_info: Optional[dict] = None
    flags: list[CheckFlag] = field(default_factory=list)
    missing_ranges: list[tuple[int, int]] = field(default_factory=list)
    header_offset: Optional[int] = None

    def add(self, name: str, status: str, reason: Optional[str] = None) -> None:
        self.flags.append(CheckFlag(name, status, reason))

    def fail(self, reason: str, name: str = "gpt") -> "SectorCheck":
        self.status = INVALID
        self.reason = reason
        self.add(name, "fail", reason)
        return self

    def unknown(self, reason: str, name: str = "gpt") -> "SectorCheck":
        self.status = UNVERIFIABLE
        self.reason = reason
        self.add(name, "unknown", reason)
        return self

    @property
    def label(self) -> str:
        return SECTOR_LABELS[self.sector_size]

    @property
    def status_label(self) -> str:
        return {VALID: "有效", INVALID: "无效", UNVERIFIABLE: "无法核实"}[self.status]


def _fmt_ranges(ranges: list[tuple[int, int]]) -> str:
    shown = ranges[:3]
    text = "、".join(f"[{a}, {b})" for a, b in shown)
    if len(ranges) > len(shown):
        text += f" 等 {len(ranges)} 段"
    return text


def _guid(raw: bytes) -> str:
    """GPT 混合字节序 GUID → 文本。"""
    a, b, c = struct.unpack_from("<IHH", raw, 0)
    d = raw[8:10].hex().upper()
    e = raw[10:16].hex().upper()
    return f"{a:08X}-{b:04X}-{c:04X}-{d}-{e}"


def _available(rd: sp.RangeRead, base: int, lo: int, hi: int) -> bool:
    """读取结果中逻辑字节 [base+lo, base+hi) 是否完整可用（missing 为绝对偏移）。"""
    if rd.out_of_bounds:
        return False
    for a, b in rd.missing:
        if a < base + hi and b > base + lo:
            return False
    return True


def check_sector(img: sp.SparseImage, sector_size: int) -> SectorCheck:
    """按给定扇区规格检查主 GPT 头与该规格下的分区项表。"""
    res = SectorCheck(sector_size=sector_size)
    label = res.label
    hdr_off = sector_size                       # 主 GPT 头位于 LBA 1
    res.header_offset = hdr_off

    # ---- 1. 签名 ----------------------------------------------------------
    sig = img.read_range(hdr_off, 8)
    if sig.out_of_bounds:
        res.unknown(
            f"逻辑镜像只有 {img.logical_size} 字节，缺少 {label} 主 GPT 头"
            f"（偏移 {hdr_off}），无法核实。", "位置")
        return res
    if not _available(sig, hdr_off, 0, 8):
        res.missing_ranges.extend(sig.missing)
        res.unknown(
            f"{label} 主 GPT 头签名所在字节 [{hdr_off}, {hdr_off + 8}) 被 "
            f"DONT_CARE 跳过（{_fmt_ranges(sig.missing)}），校验所需字节缺失，"
            "无法核实。", "头部字节")
        return res
    if sig.data != GPT_SIGNATURE:
        hint = ""
        probe = img.read_range(0, 8)
        if probe.complete and probe.data == GPT_SIGNATURE:
            hint = "（偏移 0 处出现 \"EFI PART\"，该镜像的头部可能写在 LBA 0。）"
        res.fail(
            f"{label} 下主 GPT 头（偏移 {hdr_off}）签名不是 \"EFI PART\""
            f"（实际为 {sig.data!r}）{hint}", "签名")
        return res

    # ---- 2. 头部字段 ------------------------------------------------------
    hdr = img.read_range(hdr_off, GPT_HEADER_BYTES)
    if hdr.out_of_bounds:
        res.unknown(f"{label} 主 GPT 头超出逻辑镜像，无法核实。", "位置")
        return res
    if not _available(hdr, hdr_off, 8, GPT_HEADER_BYTES):
        res.missing_ranges.extend(hdr.missing)
        res.unknown(
            f"{label} 主 GPT 头字段 [{hdr_off + 8}, {hdr_off + GPT_HEADER_BYTES}) "
            f"含 DONT_CARE 区间（{_fmt_ranges(hdr.missing)}），校验所需字节缺失，"
            "无法核实。", "头部字节")
        return res

    rev, hdr_size, hdr_crc, _reserved, current_lba, backup_lba, first_usable, \
        last_usable, disk_guid, part_lba, num_entries, entry_size, part_crc = \
        struct.unpack_from("<IIIIQQQQ16sQIII", hdr.data, 8)

    raw = hdr.data
    res.header = {
        "signature": "EFI PART",
        "revision": f"0x{rev:08X}",
        "header_size": hdr_size,
        "header_crc32": f"0x{hdr_crc:08X}",
        "current_lba": current_lba,
        "backup_lba": backup_lba,
        "first_usable_lba": first_usable,
        "last_usable_lba": last_usable,
        "disk_guid": _guid(disk_guid),
        "partition_entry_lba": part_lba,
        "num_partition_entries": num_entries,
        "partition_entry_size": entry_size,
        "partition_entry_array_crc32": f"0x{part_crc:08X}",
    }

    # 可用字段的确定性结构检查（这些字段字节已确认可读）。
    if current_lba != 1:
        res.fail(
            f"{label} 主 GPT 头 current_lba={current_lba}，按规范主头应位于 LBA 1。",
            "current_lba")
        return res
    if hdr_size < GPT_HEADER_BYTES or hdr_size > sector_size:
        res.fail(
            f"{label} 头部 size_of_header={hdr_size} 不在 "
            f"[{GPT_HEADER_BYTES}, {sector_size}] 范围内。", "header_size")
        return res
    if entry_size < ENTRY_SIZE_SUPPORTED or entry_size % 8 != 0:
        res.fail(
            f"{label} 分区项大小={entry_size} 非法"
            f"（应 ≥ {ENTRY_SIZE_SUPPORTED} 且为 8 的倍数）。", "entry_size")
        return res
    if num_entries == 0:
        res.fail(f"{label} 分区项数量为 0，不符合 GPT 规范。", "num_entries")
        return res

    # ---- 3. 头部 CRC32 ----------------------------------------------------
    if hdr_size > GPT_HEADER_BYTES:
        extra = img.read_range(hdr_off + GPT_HEADER_BYTES,
                               hdr_size - GPT_HEADER_BYTES)
        if extra.out_of_bounds:
            res.unknown(f"{label} 头部声明长度超出逻辑镜像，无法核实。", "头部字节")
            return res
        if not extra.complete:
            res.missing_ranges.extend(extra.missing)
            res.unknown(
                f"{label} 头部 CRC 覆盖区间 [{hdr_off}, {hdr_off + hdr_size}) 含 "
                f"DONT_CARE 区间（{_fmt_ranges(extra.missing)}），校验所需字节缺失，"
                "无法核实。", "头部CRC32")
            return res
        raw = raw + extra.data

    body = bytearray(raw[:hdr_size])
    struct.pack_into("<I", body, 16, 0)
    computed_hdr = zlib.crc32(bytes(body)) & 0xFFFFFFFF
    res.header["computed_header_crc32"] = f"0x{computed_hdr:08X}"
    if computed_hdr != hdr_crc:
        res.fail(
            f"{label} 主 GPT 头 CRC32 不符：头部记录 0x{hdr_crc:08X}，"
            f"计算得 0x{computed_hdr:08X}。", "头部CRC32")
        return res
    res.add("头部CRC32", "pass", f"0x{hdr_crc:08X}")

    # ---- 4. 分区项表 ------------------------------------------------------
    table_off = part_lba * sector_size
    table_len = num_entries * entry_size
    res.table_info = {
        "partition_entry_lba": part_lba,
        "num_partition_entries": num_entries,
        "partition_entry_size": entry_size,
        "byte_offset": table_off,
        "byte_length": table_len,
    }

    if entry_size != ENTRY_SIZE_SUPPORTED:
        res.unknown(
            f"{label} 分区项每项 {entry_size} 字节，超出本工具支持范围"
            f"（每项 {ENTRY_SIZE_SUPPORTED} 字节），无法核实。", "分区项大小")
        return res
    if num_entries > MAX_SUPPORTED_ENTRIES:
        res.unknown(
            f"{label} 分区项表声明 {num_entries} 项，超出本工具支持范围"
            f"（最多 {MAX_SUPPORTED_ENTRIES} 项 × {ENTRY_SIZE_SUPPORTED} 字节），"
            "无法核实。", "分区项数量")
        return res
    if table_len > MAX_TABLE_BYTES:
        res.unknown(
            f"{label} 分区项表长度 {table_len} 字节超出支持上限 "
            f"{MAX_TABLE_BYTES} 字节，无法核实。", "分区项表范围")
        return res
    if table_off + table_len > img.logical_size:
        res.unknown(
            f"{label} 分区项表 [{table_off}, {table_off + table_len}) 超出逻辑镜像"
            f"长度 {img.logical_size} 字节，无法核实。", "分区项表范围")
        return res
    if part_lba < 2:
        res.fail(
            f"{label} 分区项表 LBA={part_lba} 非法：按规范应位于主头（LBA 1）之后。",
            "分区项表位置")
        return res

    table = img.read_range(table_off, table_len)
    if table.out_of_bounds:
        res.unknown(f"{label} 分区项表超出逻辑镜像，无法核实。", "分区项表范围")
        return res
    if not table.complete:
        res.missing_ranges.extend(table.missing)
        res.unknown(
            f"{label} 分区项表 [{table_off}, {table_off + table_len}) 含 DONT_CARE "
            f"区间（{_fmt_ranges(table.missing)}），校验所需字节缺失，无法核实。",
            "分区项表CRC32")
        return res

    computed_tbl = zlib.crc32(table.data) & 0xFFFFFFFF
    res.table_info["computed_crc32"] = f"0x{computed_tbl:08X}"
    res.table_info["crc_matches"] = computed_tbl == part_crc
    if computed_tbl != part_crc:
        res.fail(
            f"{label} 分区项表 CRC32 不符：头部记录 0x{part_crc:08X}，"
            f"计算得 0x{computed_tbl:08X}。", "分区项表CRC32")
        return res
    res.add("分区项表CRC32", "pass", f"0x{part_crc:08X}")

    res.status = VALID
    res.reason = f"{label}：主 GPT 头部与分区项表 CRC32 均校验通过。"
    return res


def read_partition_entries(img: sp.SparseImage, check: SectorCheck) -> list[dict]:
    """在头部/表 CRC 均通过后读取分区项，返回名称与字节范围。"""
    if check.status != VALID or not check.table_info:
        return []
    info = check.table_info
    off = info["byte_offset"]
    entry_size = info["partition_entry_size"]
    count = min(info["num_partition_entries"], MAX_SUPPORTED_ENTRIES)

    entries: list[dict] = []
    for i in range(count):
        item = img.read_range(off + i * entry_size, entry_size)
        if not item.complete:
            continue
        type_guid = _guid(item.data[0:16])
        if type_guid == "00000000-0000-0000-0000-000000000000":
            continue  # 未使用的项
        unique_guid = _guid(item.data[16:32])
        first_lba, last_lba, attrs = struct.unpack_from("<QQQ", item.data, 32)
        name_raw = item.data[56:128]
        name = name_raw.decode("utf-16-le", errors="replace")
        name = name.split("\x00", 1)[0].strip()
        start_byte = first_lba * check.sector_size
        end_byte = (last_lba + 1) * check.sector_size
        entries.append({
            "index": i,
            "name": name or f"(未命名分区 {i + 1})",
            "named": bool(name),
            "type_guid": type_guid,
            "unique_guid": unique_guid,
            "attributes": f"0x{attrs:016X}",
            "first_lba": first_lba,
            "last_lba": last_lba,
            "start_byte": start_byte,
            "end_byte": end_byte,
            "size_bytes": max(0, end_byte - start_byte),
            "start_byte_human": sp.human_bytes(start_byte),
            "end_byte_human": sp.human_bytes(end_byte),
            "size_bytes_human": sp.human_bytes(max(0, end_byte - start_byte)),
        })
    return entries


def analyze(img: sp.SparseImage) -> dict:
    """对两种扇区规格分别核验，并按规则汇总结论。"""
    checks = [check_sector(img, s) for s in SECTOR_SIZES]
    by_size = {c.sector_size: c for c in checks}
    valid = [c for c in checks if c.status == VALID]
    invalid = [c for c in checks if c.status == INVALID]
    unverifiable = [c for c in checks if c.status == UNVERIFIABLE]

    recommendation = None
    partitions: list[dict] = []

    if len(valid) == 1 and len(unverifiable) == 0:
        verdict = "recommend"
        winner, loser = valid[0], invalid[0]
        partitions = read_partition_entries(img, winner)
        recommendation = {
            "sector_size": winner.sector_size,
            "label": winner.label,
            "reason": (f"{winner.sector_size} B 规格有效；{loser.sector_size} B "
                       f"规格确认无效（{loser.reason}）"),
            "partitions": partitions,
        }
        text = (f"推荐原盘使用 {winner.sector_size} B 扇区：{winner.sector_size} B "
                f"规格有效，{loser.sector_size} B 规格确认无效。")
    elif len(valid) == 2:
        verdict = "ambiguous"
        text = ("两种扇区规格（512 B 与 4 KiB）的主 GPT 头与分区项表 CRC32 均校验"
                "通过，存在歧义，不能据此判定原盘扇区规格。")
    elif len(valid) == 0 and len(unverifiable) == 0:
        verdict = "neither"
        text = ("两种扇区规格均确认无效：512 B 与 4 KiB 规格下主 GPT 头或分区项表 "
                "CRC32 均不通过，不给扇区规格结论。")
    else:
        verdict = "undetermined"
        parts = []
        for c in checks:
            if c.status == VALID:
                parts.append(f"{c.sector_size} B 规格有效")
            elif c.status == UNVERIFIABLE:
                parts.append(f"{c.sector_size} B 规格无法核实（{c.reason}）")
            else:
                parts.append(f"{c.sector_size} B 规格确认无效（{c.reason}）")
        text = ("无法给出扇区规格结论：" + "；".join(parts) +
                "。只有一种规格有效、另一种确认无效时才能推荐。")

    result = {
        "verdict": verdict,
        "recommendation_text": text,
        "message": text,
        "recommended_sector_size": (
            recommendation["sector_size"] if recommendation else None),
        "ambiguous": verdict == "ambiguous",
        "recommendation": recommendation,
        "partitions": partitions,
        "sector_checks": [
            {
                "sector_size": c.sector_size,
                "label": c.label,
                "status": c.status,
                "status_label": c.status_label,
                "reason": c.reason,
                "header_offset": c.header_offset,
                "header": c.header,
                "table": c.table_info,
                "missing_ranges": [[a, b] for a, b in c.missing_ranges],
                "flags": [{"name": f.name, "status": f.status, "reason": f.reason}
                          for f in c.flags],
            }
            for c in checks
        ],
    }
    return result
