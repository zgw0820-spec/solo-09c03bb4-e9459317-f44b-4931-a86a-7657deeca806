"""Android sparse image v1.0：结构校验、外层 CRC32 与逻辑镜像的按需读取。

本模块只做三件事：

1. 严格解析 sparse v1.0 容器（RAW / FILL / DONT_CARE / CRC32 块类型），
   发现截断、越界、块长不符、尾部多余字节等结构问题时给出中文原因。
2. 校验外层包的 image_checksum。标准语义是“解稀疏后逻辑镜像的 CRC32”
   （DONT_CARE 按 0 计）；同时兼容“CRC 字段清零后对整个 sparse 文件求
   CRC32”的自制约定。
3. 提供 read_range()：按逻辑镜像字节偏移读取任意小段，而不把完整逻辑
   镜像（例如 512 MiB）展开到内存或磁盘。DONT_CARE 覆盖的字节会被明确
   标记为“缺失”，供上层判断“无法核实”，而不是把它当成无效。

镜像随机访问只需针对 GPT 头部（≤ 一个扇区）和分区项表（≤16 KiB），
因此无需物化整个逻辑镜像，也不产生任何临时文件。
"""

from __future__ import annotations

import bisect
import hashlib
import struct
import zlib
from dataclasses import dataclass, field
from typing import Optional

SPARSE_MAGIC = 0xED26FF3A
SPARSE_HEADER_SIZE = 28
CHUNK_HEADER_SIZE = 12

CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_DONT_CARE = 0xCAC3
CHUNK_CRC32 = 0xCAC4

CHUNK_TYPE_NAMES = {
    CHUNK_RAW: "RAW",
    CHUNK_FILL: "FILL",
    CHUNK_DONT_CARE: "DONT_CARE",
    CHUNK_CRC32: "CRC32",
}

HEADER_STRUCT = struct.Struct("<IHHHHIIII")
CHUNK_STRUCT = struct.Struct("<HHII")

DEFAULT_MAX_LOGICAL_BYTES = 512 * 1024 * 1024

_CRC_PIECE = b"\x00" * (1 << 20)          # 1 MiB 零块，用于增量 CRC
_FILL_PIECE_BLOCKS = 1 << 18              # 262144 × 4 B = 1 MiB


class SparseError(Exception):
    """可向用户说明的 sparse 容器错误；不携带任何 GPT/扇区结论。"""

    def __init__(self, code: str, message: str, status: int = 400,
                 detail: Optional[dict] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.detail = detail or {}


def chunk_type_name(ctype: int) -> str:
    return CHUNK_TYPE_NAMES.get(ctype, f"0x{ctype:04X}")


def human_bytes(n: int) -> str:
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(n)} B"
            return f"{n:.2f} {unit}"
        n /= 1024.0
    return f"{n:.2f} TiB"


def crc32_zeros(length: int, crc: int = 0) -> int:
    """增量计算 length 个零字节的 CRC32，内存占用恒定。"""
    while length >= len(_CRC_PIECE):
        crc = zlib.crc32(_CRC_PIECE, crc)
        length -= len(_CRC_PIECE)
    if length:
        crc = zlib.crc32(_CRC_PIECE[:length], crc)
    return crc & 0xFFFFFFFF


def crc32_repeated(pattern: bytes, length: int, crc: int = 0) -> int:
    """增量计算 4 字节模式重复构成的 length 字节的 CRC32。"""
    if len(pattern) != 4:
        raise ValueError("fill pattern must be 4 bytes")
    piece = pattern * _FILL_PIECE_BLOCKS
    piece_len = len(piece)
    while length >= piece_len:
        crc = zlib.crc32(piece, crc)
        length -= piece_len
    if length:
        crc = zlib.crc32(piece[:length], crc)
    return crc & 0xFFFFFFFF


@dataclass
class Chunk:
    index: int
    ctype: int
    reserved: int
    block_count: int
    total_sz: int
    block_start: int
    payload_offset: int
    payload_len: int
    fill: Optional[bytes] = None

    @property
    def type_name(self) -> str:
        return chunk_type_name(self.ctype)


@dataclass
class RangeRead:
    """一段逻辑镜像字节的读取结果。"""

    data: bytes
    missing: list[tuple[int, int]] = field(default_factory=list)
    out_of_bounds: bool = False

    @property
    def complete(self) -> bool:
        return not self.missing and not self.out_of_bounds

    @property
    def has_dont_care(self) -> bool:
        return bool(self.missing)


@dataclass
class SparseImage:
    data: bytes
    magic: int
    major: int
    minor: int
    file_hdr_sz: int
    chunk_hdr_sz: int
    block_size: int
    total_blocks: int
    total_chunks: int
    image_checksum: int
    crc_logical: int
    crc_file_zeroed: int
    checksum_status: str                 # valid | absent
    checksum_scheme: Optional[str]
    sha256: str
    chunks: list[Chunk]
    data_chunks: list[Chunk]             # 仅参与逻辑地址映射的块
    _starts: list[int]

    @property
    def logical_size(self) -> int:
        return self.total_blocks * self.block_size

    # ---- 逻辑镜像随机访问 --------------------------------------------------
    def _chunk_at(self, block: int) -> Chunk:
        i = bisect.bisect_right(self._starts, block) - 1
        if i < 0:
            raise SparseError("internal_error", "逻辑块地址没有对应的 sparse 块。")
        ch = self.data_chunks[i]
        if block >= ch.block_start + ch.block_count:
            raise SparseError("internal_error", "逻辑块地址落在 sparse 块之外。")
        return ch

    def read_range(self, offset: int, length: int) -> RangeRead:
        """读取逻辑镜像 [offset, offset+length)。

        返回的 data 总是长度恰为 length；缺失（DONT_CARE）区间在
        missing 中按逻辑字节区间列出，缓冲区对应位置为 0。请求超出
        逻辑镜像范围时 out_of_bounds=True。

        该方法只分配 length 字节，不展开整个镜像。
        """
        if offset < 0 or length < 0:
            raise ValueError("offset/length must be non-negative")
        if length == 0:
            return RangeRead(b"")
        end = offset + length
        if end > self.logical_size:
            return RangeRead(b"\x00" * length, out_of_bounds=True)

        buf = bytearray(length)
        missing: list[tuple[int, int]] = []
        pos = offset
        blk = self.block_size

        while pos < end:
            block = pos // blk
            in_block = pos - block * blk
            ch = self._chunk_at(block)
            chunk_end_block = ch.block_start + ch.block_count
            seg_end = min(end, chunk_end_block * blk)
            seg_len = seg_end - pos
            local = (block - ch.block_start) * blk + in_block

            if ch.ctype == CHUNK_RAW:
                src = ch.payload_offset + local
                buf[pos - offset:pos - offset + seg_len] = self.data[src:src + seg_len]
            elif ch.ctype == CHUNK_FILL:
                pattern = ch.fill or b"\x00\x00\x00\x00"
                phase = local % 4
                repeated = (pattern * ((seg_len + phase) // 4 + 1))[phase:phase + seg_len]
                buf[pos - offset:pos - offset + seg_len] = repeated
            else:  # DONT_CARE
                missing.append((pos, seg_end))
            pos = seg_end

        return RangeRead(bytes(buf), missing, False)

    # ---- 外层 CRC ----------------------------------------------------------
    def compute_logical_crc(self) -> int:
        """按标准语义计算解稀疏逻辑镜像 CRC32（DONT_CARE 按 0 计）。"""
        crc = 0
        mv = memoryview(self.data)
        blk = self.block_size
        for ch in self.data_chunks:
            logical_len = ch.block_count * blk
            if ch.ctype == CHUNK_RAW:
                crc = zlib.crc32(
                    mv[ch.payload_offset:ch.payload_offset + ch.payload_len], crc)
            elif ch.ctype == CHUNK_FILL:
                crc = crc32_repeated(ch.fill or b"\x00\x00\x00\x00",
                                     logical_len, crc)
            else:
                crc = crc32_zeros(logical_len, crc)
        return crc & 0xFFFFFFFF


def parse_sparse(data: bytes,
                 max_logical_bytes: int = DEFAULT_MAX_LOGICAL_BYTES) -> SparseImage:
    """解析并校验一个 Android sparse v1.0 包。任何外层问题都抛 SparseError。"""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SparseError("bad_input", "上传内容不是字节数据。")
    data = bytes(data)
    n = len(data)

    if n < SPARSE_HEADER_SIZE:
        raise SparseError(
            "truncated_header",
            f"文件只有 {n} 字节，不足 sparse v1.0 头部的 {SPARSE_HEADER_SIZE} 字节，"
            "无法解析，外层包已截断。",
            detail={"file_size": n, "required": SPARSE_HEADER_SIZE},
        )

    (magic, major, minor, file_hdr_sz, chunk_hdr_sz, block_size,
     total_blocks, total_chunks, image_checksum) = HEADER_STRUCT.unpack_from(data, 0)

    if magic != SPARSE_MAGIC:
        raise SparseError(
            "bad_magic",
            f"魔数错误：期望 Android sparse 魔数 0x{SPARSE_MAGIC:08X}，"
            f"实际为 0x{magic:08X}；该文件不是 Android sparse 镜像。",
            detail={"expected": f"0x{SPARSE_MAGIC:08X}", "actual": f"0x{magic:08X}"},
        )
    if major != 1:
        raise SparseError(
            "unsupported_version",
            f"仅支持 Android sparse v1.0（major_version=1），本包为 "
            f"{major}.{minor}，无法按 v1.0 规则核验。",
            detail={"major": major, "minor": minor},
        )
    if file_hdr_sz < SPARSE_HEADER_SIZE:
        raise SparseError(
            "bad_header_size",
            f"file_header_size={file_hdr_sz} 小于标准头部 {SPARSE_HEADER_SIZE} 字节。",
            detail={"file_header_size": file_hdr_sz},
        )
    if chunk_hdr_sz < CHUNK_HEADER_SIZE:
        raise SparseError(
            "bad_chunk_header_size",
            f"chunk_header_size={chunk_hdr_sz} 小于标准块头 {CHUNK_HEADER_SIZE} 字节。",
            detail={"chunk_header_size": chunk_hdr_sz},
        )
    if block_size < 4 or block_size % 4 != 0:
        raise SparseError(
            "bad_block_size",
            f"block_size={block_size} 非法：必须是 4 的倍数且不小于 4。",
            detail={"block_size": block_size},
        )
    if file_hdr_sz > n:
        raise SparseError(
            "truncated_header",
            f"file_header_size={file_hdr_sz} 超过文件实际长度 {n} 字节，外层包已截断。",
            detail={"file_header_size": file_hdr_sz, "file_size": n},
        )

    logical_size = total_blocks * block_size
    if logical_size > max_logical_bytes:
        raise SparseError(
            "image_too_large",
            f"逻辑镜像长度为 {human_bytes(logical_size)}（{total_blocks} 块 × "
            f"{block_size} 字节），超过服务端允许的 {human_bytes(max_logical_bytes)}。",
            status=413,
            detail={"logical_size": logical_size, "max_logical_bytes": max_logical_bytes},
        )

    chunks: list[Chunk] = []
    data_chunks: list[Chunk] = []
    off = file_hdr_sz
    cursor = 0
    logical_crc = 0
    mv = memoryview(data)

    for idx in range(total_chunks):
        if off + CHUNK_HEADER_SIZE > n:
            raise SparseError(
                "truncated_chunk_header",
                f"第 {idx + 1}/{total_chunks} 个 sparse 块头在文件末尾被截断"
                f"（偏移 {off}，文件仅 {n} 字节），外层包已截断。",
                detail={"chunk_index": idx, "offset": off, "file_size": n},
            )

        ctype, reserved, chunk_blocks, total_sz = CHUNK_STRUCT.unpack_from(data, off)
        label = chunk_type_name(ctype)

        if ctype not in CHUNK_TYPE_NAMES:
            raise SparseError(
                "unsupported_chunk_type",
                f"第 {idx + 1} 个块使用了不支持的 sparse 块类型 0x{ctype:04X}。",
                detail={"chunk_index": idx, "chunk_type": f"0x{ctype:04X}"},
            )

        if ctype == CHUNK_CRC32:
            expected_total = chunk_hdr_sz + 4
            if chunk_blocks != 0:
                raise SparseError(
                    "bad_chunk",
                    f"第 {idx + 1} 个 CRC32 块声明覆盖 {chunk_blocks} 个块，"
                    "而 CRC32 元数据块不应覆盖逻辑块。",
                    detail={"chunk_index": idx},
                )
        elif chunk_blocks == 0:
            raise SparseError(
                "bad_chunk",
                f"第 {idx + 1} 个块（{label}）声明覆盖 0 个逻辑块，包结构异常。",
                detail={"chunk_index": idx},
            )
        elif ctype == CHUNK_RAW:
            expected_total = chunk_hdr_sz + chunk_blocks * block_size
        elif ctype == CHUNK_FILL:
            expected_total = chunk_hdr_sz + 4
        else:  # DONT_CARE
            expected_total = chunk_hdr_sz

        if total_sz != expected_total or total_sz < CHUNK_HEADER_SIZE:
            raise SparseError(
                "bad_chunk_size",
                f"第 {idx + 1} 个块（{label}）的 total_sz={total_sz} 与按块数 "
                f"{chunk_blocks}、block_size {block_size} 推算的 {expected_total} 不一致。",
                detail={"chunk_index": idx, "type": label,
                        "total_sz": total_sz, "expected_total": expected_total},
            )

        if off + total_sz > n:
            raise SparseError(
                "truncated_chunk",
                f"第 {idx + 1} 个块（{label}）声明占 {total_sz} 字节，但文件在偏移 "
                f"{off + total_sz} 处提前结束（文件共 {n} 字节），外层包已截断。",
                detail={"chunk_index": idx, "end_offset": off + total_sz,
                        "file_size": n},
            )

        payload_off = off + chunk_hdr_sz

        if ctype == CHUNK_CRC32:
            chunk = Chunk(index=idx, ctype=ctype, reserved=reserved,
                          block_count=0, total_sz=total_sz,
                          block_start=cursor, payload_offset=payload_off,
                          payload_len=4, fill=None)
            chunks.append(chunk)
            off += total_sz
            continue

        start = cursor
        end = cursor + chunk_blocks
        if end > total_blocks:
            raise SparseError(
                "block_overflow",
                f"第 {idx + 1} 个块（{label}）覆盖逻辑块 [{start}, {end})，"
                f"超出头部 total_blocks={total_blocks}。",
                detail={"chunk_index": idx, "start_block": start,
                        "end_block": end, "total_blocks": total_blocks},
            )

        fill = None
        if ctype == CHUNK_RAW:
            payload_len = chunk_blocks * block_size
            logical_crc = zlib.crc32(
                mv[payload_off:payload_off + payload_len], logical_crc)
        elif ctype == CHUNK_FILL:
            payload_len = 4
            fill = bytes(data[payload_off:payload_off + 4])
            logical_crc = crc32_repeated(fill, chunk_blocks * block_size, logical_crc)
        else:
            payload_len = 0
            logical_crc = crc32_zeros(chunk_blocks * block_size, logical_crc)

        chunk = Chunk(index=idx, ctype=ctype, reserved=reserved,
                      block_count=chunk_blocks, total_sz=total_sz,
                      block_start=start, payload_offset=payload_off,
                      payload_len=payload_len, fill=fill)
        chunks.append(chunk)
        data_chunks.append(chunk)
        cursor = end
        off += total_sz

    if off != n:
        raise SparseError(
            "trailing_bytes",
            f"全部 {total_chunks} 个块解析完毕后，文件末尾还剩 {n - off} 个多余字节，"
            "不符合 sparse v1.0 文件结构。",
            detail={"trailing_bytes": n - off, "parsed_end": off, "file_size": n},
        )
    if cursor != total_blocks:
        raise SparseError(
            "block_count_mismatch",
            f"所有块覆盖的逻辑块数合计为 {cursor}，与头部 total_blocks="
            f"{total_blocks} 不一致。",
            detail={"covered_blocks": cursor, "total_blocks": total_blocks},
        )

    logical_crc &= 0xFFFFFFFF
    # 兼容自制工具：把 image_checksum 字段清零后对整个 sparse 文件求 CRC32。
    file_crc = zlib.crc32(mv[:24])
    file_crc = zlib.crc32(b"\x00\x00\x00\x00", file_crc)
    file_crc = zlib.crc32(mv[28:], file_crc) & 0xFFFFFFFF

    if image_checksum == 0:
        checksum_status = "absent"
        scheme = None
    elif image_checksum == logical_crc:
        checksum_status = "valid"
        scheme = "logical-image-crc32"
    elif image_checksum == file_crc:
        checksum_status = "valid"
        scheme = "sparse-file-crc32-field-zeroed"
    else:
        raise SparseError(
            "crc_mismatch",
            f"外层包 CRC32 校验失败：头部 image_checksum=0x{image_checksum:08X}，"
            f"按解稀疏逻辑镜像（DONT_CARE 按 0）计算为 0x{logical_crc:08X}"
            f"（按整包校验字段清零计算为 0x{file_crc:08X}）。"
            "外层包已损坏或校验值不正确，不能给出扇区规格结论。",
            detail={
                "header_checksum": f"0x{image_checksum:08X}",
                "computed_logical_crc32": f"0x{logical_crc:08X}",
                "computed_file_zeroed_crc32": f"0x{file_crc:08X}",
                "has_dont_care": any(c.ctype == CHUNK_DONT_CARE for c in data_chunks),
            },
        )

    return SparseImage(
        data=data, magic=magic, major=major, minor=minor,
        file_hdr_sz=file_hdr_sz, chunk_hdr_sz=chunk_hdr_sz,
        block_size=block_size, total_blocks=total_blocks,
        total_chunks=total_chunks, image_checksum=image_checksum,
        crc_logical=logical_crc, crc_file_zeroed=file_crc,
        checksum_status=checksum_status, checksum_scheme=scheme,
        sha256=hashlib.sha256(data).hexdigest(),
        chunks=chunks, data_chunks=data_chunks,
        _starts=[c.block_start for c in data_chunks],
    )


# ---------------------------------------------------------------------------
# 内置样包：512 MiB 逻辑镜像、< 1 MiB sparse 包，内含 GPT 示例
# ---------------------------------------------------------------------------

SAMPLE_FILENAME = "sample-gpt-4k-sparse-v1.sparse"
SAMPLE_LOGICAL_SIZE = 512 * 1024 * 1024
SAMPLE_BLOCK_SIZE = 4096                     # sparse 块大小（与扇区大小无关）
SAMPLE_ENTRY_SIZE = 128
SAMPLE_ENTRY_COUNT = 128                     # 4 KiB 规格的完整分区项表
SAMPLE_PARTITIONS = (                        # (起始 LBA, 结束 LBA(含), 名称)
    (16, 2047, "boot"),
    (2048, 4095, "system"),
    (4096, 8191, "vendor"),
)

_LINUX_FS_GUID = "0FC63DAF-8483-4772-8E79-02CA8B7FA1B2"
_SAMPLE_DISK_GUID = "12345678-1234-5678-9ABC-DEF012345678"


def _guid_bytes_from_text(text: str) -> bytes:
    """'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' → GPT 混合字节序 16 字节。"""
    parts = text.replace("-", "")
    a = int(parts[0:8], 16)
    b = int(parts[8:12], 16)
    c = int(parts[12:16], 16)
    return struct.pack("<IHH", a, b, c) + bytes.fromhex(parts[16:32])


def _build_gpt_entries(partitions) -> bytes:
    table = bytearray(SAMPLE_ENTRY_COUNT * SAMPLE_ENTRY_SIZE)
    type_guid = _guid_bytes_from_text(_LINUX_FS_GUID)
    for i, (first_lba, last_lba, name) in enumerate(partitions):
        unique = _guid_bytes_from_text(
            f"0000000{i + 1}-0000-4000-8000-00000000000{i + 1}")
        off = i * SAMPLE_ENTRY_SIZE
        table[off:off + 16] = type_guid
        table[off + 16:off + 32] = unique
        struct.pack_into("<QQQ", table, off + 32, first_lba, last_lba, 0)
        enc = name.encode("utf-16-le")
        table[off + 56:off + 56 + len(enc)] = enc
    return bytes(table)


def _gpt_header_bytes(current_lba: int, backup_lba: int, entry_lba: int,
                      num_entries: int, entry_size: int,
                      table_crc: int) -> bytes:
    """构造 92 字节 GPT 头并回填 header CRC32。"""
    body = bytearray(92)
    body[0:8] = b"EFI PART"
    struct.pack_into(
        "<IIIIQQQQ16sQIII", body, 8,
        0x00010000,                  # revision
        92,                          # size_of_header
        0,                           # CRC 占位
        0,                           # reserved
        current_lba, backup_lba,
        34, 0,                       # first/last usable（与校验无关）
        _guid_bytes_from_text(_SAMPLE_DISK_GUID),
        entry_lba, num_entries, entry_size, table_crc)
    crc = zlib.crc32(bytes(body)) & 0xFFFFFFFF
    struct.pack_into("<I", body, 16, crc)
    return bytes(body)


def build_sample() -> bytes:
    """确定性地构造一份演示用 sparse 包（逻辑镜像恰为 512 MiB）。

    布局（逻辑字节偏移，GPT 按规范头部位于 LBA 1、分区项表位于 LBA 2）：
        0           一块全零 RAW（固定 4 KiB）→ 512 B 规格的 LBA 1 处为全零，
                    签名不是 "EFI PART"，因此 512 B 规格确认无效
        4096        4 KiB 规格的 GPT 头（LBA 1）
        8192        4 KiB 规格分区项表，128 项 × 128 字节（LBA 2），
                    一项不缺 → 4 KiB 规格有效

    于是样包得到明确结论：推荐 4 KiB 扇区，并列出 3 个示例分区。
    被引用的块写成 RAW（共 24 KiB），其余全部 DONT_CARE；
    文件远小于 1 MiB，而逻辑长度是完整的 512 MiB。
    """
    blk = SAMPLE_BLOCK_SIZE
    total_blocks = SAMPLE_LOGICAL_SIZE // blk
    table4k = _build_gpt_entries(SAMPLE_PARTITIONS)
    table4k_crc = zlib.crc32(table4k) & 0xFFFFFFFF
    header4k = _gpt_header_bytes(1, 2, 2, SAMPLE_ENTRY_COUNT,
                                 SAMPLE_ENTRY_SIZE, table4k_crc)

    # 逻辑字节 0..24576：全零块 + 4 KiB 头部块 + 16 KiB 分区项表（块 0..5）。
    region = bytearray(6 * blk)
    region[blk:blk + 92] = header4k                 # 偏移 4096 = LBA 1
    region[2 * blk:2 * blk + len(table4k)] = table4k  # 偏移 8192 = LBA 2

    out_chunks: list[bytes] = []
    chunk_count = 0
    logical_crc = 0

    out_chunks.append(CHUNK_STRUCT.pack(
        CHUNK_RAW, 0, 6, CHUNK_HEADER_SIZE + len(region)))
    out_chunks.append(bytes(region))
    logical_crc = zlib.crc32(bytes(region)) & 0xFFFFFFFF
    chunk_count = 1

    remaining = total_blocks - 6
    if remaining > 0:
        out_chunks.append(CHUNK_STRUCT.pack(
            CHUNK_DONT_CARE, 0, remaining, CHUNK_HEADER_SIZE))
        logical_crc = crc32_zeros(remaining * blk, logical_crc)
        chunk_count += 1

    header = HEADER_STRUCT.pack(
        SPARSE_MAGIC, 1, 0, SPARSE_HEADER_SIZE, CHUNK_HEADER_SIZE,
        blk, total_blocks, chunk_count, logical_crc)
    return header + b"".join(out_chunks)


def outer_summary(img: SparseImage) -> dict:
    """外层 sparse 包的可展示摘要（不含任何 GPT 判断）。"""
    chunk_types: dict[str, int] = {}
    for ch in img.chunks:
        chunk_types[ch.type_name] = chunk_types.get(ch.type_name, 0) + 1
    return {
        "magic": f"0x{img.magic:08X}",
        "version": f"{img.major}.{img.minor}",
        "file_header_size": img.file_hdr_sz,
        "chunk_header_size": img.chunk_hdr_sz,
        "block_size": img.block_size,
        "block_size_human": human_bytes(img.block_size),
        "total_blocks": img.total_blocks,
        "total_chunks": img.total_chunks,
        "logical_size": img.logical_size,
        "logical_size_human": human_bytes(img.logical_size),
        "image_checksum": f"0x{img.image_checksum:08X}",
        "computed_logical_crc32": f"0x{img.crc_logical:08X}",
        "checksum_status": img.checksum_status,
        "checksum_scheme": img.checksum_scheme,
        "chunk_type_counts": chunk_types,
        "has_dont_care": any(c.ctype == CHUNK_DONT_CARE for c in img.data_chunks),
    }
