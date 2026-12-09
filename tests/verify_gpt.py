#!/usr/bin/env python3
"""离线验证 sparse 解析、外层 CRC32、GPT 双规格核验与判定规则。

用法（仓库根目录）：python3 -B tests/verify_gpt.py
"""
from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import gpt, sparse as sp  # noqa: E402

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, label: str) -> None:
    global CHECKS
    CHECKS += 1
    if cond:
        print(f"  ok  {label}")
    else:
        FAILURES.append(label)
        print(f"  FAIL {label}")


# ---------------------------------------------------------------------------
# 构造 sparse 包 / GPT 结构的小工具
# ---------------------------------------------------------------------------

def guid_bytes(text: str) -> bytes:
    p = text.replace("-", "")
    return (struct.pack("<IHH", int(p[0:8], 16), int(p[8:12], 16), int(p[12:16], 16))
            + bytes.fromhex(p[16:32]))


def gpt_header(entry_lba: int, num_entries: int, entry_size: int,
               table_crc: int, current_lba: int = 1,
               backup_lba: int = 2, corrupt_crc: bool = False) -> bytes:
    body = bytearray(92)
    body[0:8] = b"EFI PART"
    struct.pack_into(
        "<IIIIQQQQ16sQIII", body, 8,
        0x00010000, 92, 0, 0, current_lba, backup_lba, 34, 0,
        guid_bytes("11111111-2222-3333-4444-555555555555"),
        entry_lba, num_entries, entry_size, table_crc)
    crc = zlib.crc32(bytes(body)) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xFFFFFFFF
    struct.pack_into("<I", body, 16, crc)
    return bytes(body)


def gpt_table(count: int, entry_size: int, name: str = "part") -> bytes:
    table = bytearray(count * entry_size)
    table[0:16] = guid_bytes("0FC63DAF-8483-4772-8E79-02CA8B7FA1B2")
    table[16:32] = guid_bytes("22222222-3333-4444-5555-666666666666")
    struct.pack_into("<QQQ", table, 32, 34, 100, 0)
    enc = name.encode("utf-16-le")
    table[56:56 + len(enc)] = enc
    return bytes(table)


def sparse_from_regions(blk: int, total_blocks: int,
                        raw_regions: dict[int, bytes]) -> bytes:
    """把 {起始块: 原始字节} 写成 RAW，其余全部 DONT_CARE（按块合并）。"""
    chunks: list[bytes] = []
    crc = 0
    count = 0
    cursor = 0

    def emit_dc(blocks: int) -> None:
        nonlocal crc, count, cursor
        if blocks <= 0:
            return
        chunks.append(sp.CHUNK_STRUCT.pack(sp.CHUNK_DONT_CARE, 0, blocks, 12))
        crc = sp.crc32_zeros(blocks * blk, crc)
        cursor += blocks
        count += 1

    def emit_raw(payload: bytes) -> None:
        nonlocal crc, count, cursor
        blocks = len(payload) // blk
        assert len(payload) == blocks * blk and blocks > 0
        chunks.append(sp.CHUNK_STRUCT.pack(
            sp.CHUNK_RAW, 0, blocks, 12 + len(payload)))
        chunks.append(payload)
        crc = zlib.crc32(payload, crc)
        cursor += blocks
        count += 1

    for start in sorted(raw_regions):
        emit_dc(start - cursor)
        emit_raw(raw_regions[start])
    emit_dc(total_blocks - cursor)

    header = sp.HEADER_STRUCT.pack(
        sp.SPARSE_MAGIC, 1, 0, 28, 12, blk, total_blocks, count,
        crc & 0xFFFFFFFF)
    return header + b"".join(chunks)


# ---------------------------------------------------------------------------
# 测试
# ---------------------------------------------------------------------------

def test_sample() -> None:
    print("\n[1] 内置样包")
    data = sp.build_sample()
    check(len(data) < 1024 * 1024, f"样包 {len(data)} B < 1 MiB")
    img = sp.parse_sparse(data)
    check(img.logical_size == 512 * 1024 * 1024,
          f"逻辑镜像 {img.logical_size} == 512 MiB")
    check(img.checksum_status == "valid", "外层头部 CRC32 有效")
    check(img.checksum_scheme == "logical-image-crc32", "外层 CRC 方案为标准逻辑镜像")

    result = gpt.analyze(img)
    check(result["verdict"] == "recommend", f"结论=recommend（实际 {result['verdict']}）")
    check(result["recommended_sector_size"] == 4096,
          f"推荐 4096 B（实际 {result['recommended_sector_size']}）")
    checks = {c["sector_size"]: c for c in result["sector_checks"]}
    check(checks[4096]["status"] == "valid", "4 KiB 规格有效")
    check(checks[512]["status"] == "invalid", "512 B 规格无效")
    check(len(result["partitions"]) == 3, f"分区数 3（实际 {len(result['partitions'])}）")
    names = [p["name"] for p in result["partitions"]]
    check(names == ["boot", "system", "vendor"], f"分区名 {names}")
    for p in result["partitions"]:
        check(p["start_byte"] == p["first_lba"] * 4096, f"{p['name']} 起始字节按 4 KiB 换算")
        check(p["end_byte"] == (p["last_lba"] + 1) * 4096, f"{p['name']} 结束字节按 4 KiB 换算")
        check(p["end_byte"] > p["start_byte"], f"{p['name']} 字节范围非空")

    # 确定性
    check(sp.build_sample() == data, "样包生成确定（重复生成字节一致）")


def test_recommend_512() -> None:
    print("\n[2] 512 B 有效、4 KiB 无效 → 推荐 512 B")
    blk = 4096
    total = 8
    table = gpt_table(4, 128, "alpha")
    tcrc = zlib.crc32(table) & 0xFFFFFFFF
    region = bytearray(2 * blk)
    region[512:604] = gpt_header(2, 4, 128, tcrc)
    region[1024:1024 + len(table)] = table
    # 块 1 也为 RAW 且全零：4 KiB 规格可读但签名不符 → 确认无效
    img = sp.parse_sparse(sparse_from_regions(blk, total, {0: bytes(region)}))
    result = gpt.analyze(img)
    checks = {c["sector_size"]: c for c in result["sector_checks"]}
    check(checks[4096]["status"] == "invalid", f"4 KiB {checks[4096]['status']}")
    check(result["verdict"] == "recommend", f"结论 {result['verdict']}")
    check(result["recommended_sector_size"] == 512, f"推荐 {result['recommended_sector_size']}")
    check(result["partitions"][0]["name"] == "alpha", "分区名 alpha")
    check(result["partitions"][0]["start_byte"] == 34 * 512, "字节范围按 512 B 换算")
    check(result["partitions"][0]["end_byte"] == 101 * 512, "字节范围按 512 B 换算")


def test_ambiguous() -> None:
    print("\n[3] 两种规格都有效 → 歧义，不推荐")
    blk = 4096
    total = 8
    t512 = gpt_table(4, 128, "a")
    t4k = gpt_table(4, 128, "b")
    region = bytearray(3 * blk)
    region[512:604] = gpt_header(2, 4, 128, zlib.crc32(t512) & 0xFFFFFFFF)
    region[1024:1024 + len(t512)] = t512
    region[4096:4188] = gpt_header(2, 4, 128, zlib.crc32(t4k) & 0xFFFFFFFF)
    region[8192:8192 + len(t4k)] = t4k
    img = sp.parse_sparse(sparse_from_regions(blk, total, {0: bytes(region)}))
    result = gpt.analyze(img)
    check(result["verdict"] == "ambiguous", f"结论 {result['verdict']}")
    check(result["recommended_sector_size"] is None, "不给推荐规格")
    check(all(c["status"] == "valid" for c in result["sector_checks"]), "两种规格均有效")


def test_dont_care_unverifiable() -> None:
    print("\n[4] DONT_CARE 导致分区项表缺失 → 无法核实，不能判无效")
    blk = 4096
    total = 8
    # 4 KiB 头部有效，但分区项表位置整块 DONT_CARE；512 B 规格签名不符（无效）。
    region = bytearray(2 * blk)
    region[4096:4188] = gpt_header(3, 4, 128, 0xABCD1234, backup_lba=2048)
    img = sp.parse_sparse(sparse_from_regions(blk, total, {0: bytes(region)}))
    result = gpt.analyze(img)
    checks = {c["sector_size"]: c for c in result["sector_checks"]}
    check(checks[4096]["status"] == "unverifiable", f"4 KiB {checks[4096]['status']}")
    check("DONT_CARE" in checks[4096]["reason"], "原因说明 DONT_CARE 缺失")
    check(checks[4096]["missing_ranges"], "报告缺失字节区间")
    check(result["verdict"] == "undetermined", f"结论 {result['verdict']}")
    check(result["recommended_sector_size"] is None, "不推荐规格")

    # 4 KiB 头部签名所在字节落在 DONT_CARE（只写全零块，块 1 缺失）
    img = sp.parse_sparse(sparse_from_regions(blk, 8, {0: b"\x00" * blk}))
    result = gpt.analyze(img)
    checks = {c["sector_size"]: c for c in result["sector_checks"]}
    check(checks[4096]["status"] == "unverifiable", "4 KiB 头部缺失 → 无法核实")
    check(checks[512]["status"] == "invalid", "512 B 头部缺失/签名不符 → 无效")


def test_bad_entries_range() -> None:
    print("\n[5] 分区项表超出支持范围 → 无法核实，不判无效")
    blk = 4096
    total = 32
    table = gpt_table(129, 128, "big")
    region = bytearray(18 * blk)
    region[4096:4188] = gpt_header(2, 129, 128, zlib.crc32(table) & 0xFFFFFFFF)
    region[8192:8192 + len(table)] = table
    img = sp.parse_sparse(sparse_from_regions(blk, total, {0: bytes(region)}))
    result = gpt.analyze(img)
    checks = {c["sector_size"]: c for c in result["sector_checks"]}
    check(checks[4096]["status"] == "unverifiable", f"129 项 → {checks[4096]['status']}")
    check("超出本工具支持范围" in checks[4096]["reason"], "原因说明超出支持范围")
    check(result["verdict"] == "undetermined", f"结论 {result['verdict']}")

    # 每项 256 字节也超出支持范围
    table = gpt_table(8, 256, "wide")
    region = bytearray(4 * blk)
    region[4096:4188] = gpt_header(2, 8, 256, zlib.crc32(table) & 0xFFFFFFFF)
    region[8192:8192 + len(table)] = table
    img = sp.parse_sparse(sparse_from_regions(blk, total, {0: bytes(region)}))
    checks = {c["sector_size"]: c for c in gpt.analyze(img)["sector_checks"]}
    check(checks[4096]["status"] == "unverifiable", "256 B 项大小 → 无法核实")

    # 128 项 × 128 B = 16 KiB 恰好在上限内，且有效
    table = gpt_table(128, 128, "max")
    region = bytearray(2 * blk + len(table))
    region[4096:4188] = gpt_header(2, 128, 128, zlib.crc32(table) & 0xFFFFFFFF)
    region[8192:8192 + len(table)] = table
    img = sp.parse_sparse(sparse_from_regions(blk, total, {0: bytes(region)}))
    checks = {c["sector_size"]: c for c in gpt.analyze(img)["sector_checks"]}
    check(checks[4096]["status"] == "valid", "128 项 × 128 B 有效")


def test_split_partial_missing() -> None:
    print("\n[6] 分区项表跨 RAW/DONT_CARE → 无法核实")
    blk = 4096
    total = 8
    # 表长 16 KiB（128 项），位于块 2..5；只写块 2、3 的字节，块 4、5 缺失。
    table = gpt_table(128, 128, "s")
    region = bytearray(4 * blk)
    region[4096:4188] = gpt_header(2, 128, 128, zlib.crc32(table) & 0xFFFFFFFF)
    region[8192:8192 + 2 * blk] = table[:2 * blk]
    img = sp.parse_sparse(sparse_from_regions(blk, total, {0: bytes(region)}))
    result = gpt.analyze(img)
    checks = {c["sector_size"]: c for c in result["sector_checks"]}
    check(checks[4096]["status"] == "unverifiable", f"部分缺失 → {checks[4096]['status']}")
    check(result["verdict"] == "undetermined", f"结论 {result['verdict']}")
    # 缺失区间必须落在表的后半
    mr = checks[4096]["missing_ranges"]
    check(any(b > 8192 + 2 * blk for a, b in mr), "缺失区间在表后段")


def test_both_invalid() -> None:
    print("\n[7] 两种规格都无效 → 不给结论")
    blk = 4096
    # 前两块都读得到但都是全零 → 两种规格签名都不符，确认无效
    img = sp.parse_sparse(sparse_from_regions(blk, 8, {0: b"\x00" * (2 * blk)}))
    result = gpt.analyze(img)
    check(result["verdict"] == "neither", f"结论 {result['verdict']}")
    check(all(c["status"] == "invalid" for c in result["sector_checks"]), "两种均无效")
    check(result["recommended_sector_size"] is None, "不推荐")


def test_header_crc_invalid() -> None:
    print("\n[8] 头部 CRC 不符 → 无效")
    blk = 4096
    table = gpt_table(4, 128, "x")
    region = bytearray(3 * blk)
    region[4096:4188] = gpt_header(2, 4, 128, zlib.crc32(table) & 0xFFFFFFFF,
                                   corrupt_crc=True)
    region[8192:8192 + len(table)] = table
    result = gpt.analyze(sp.parse_sparse(sparse_from_regions(blk, 8, {0: bytes(region)})))
    checks = {c["sector_size"]: c for c in result["sector_checks"]}
    check(checks[4096]["status"] == "invalid", f"4 KiB {checks[4096]['status']}")
    check("主 GPT 头 CRC32 不符" in checks[4096]["reason"], "说明 CRC 不符")


def test_table_crc_invalid() -> None:
    print("\n[9] 分区项表 CRC 不符 → 无效")
    blk = 4096
    table = bytearray(gpt_table(4, 128, "y"))
    tcrc = zlib.crc32(bytes(table)) & 0xFFFFFFFF
    region = bytearray(3 * blk)
    region[4096:4188] = gpt_header(2, 4, 128, tcrc)
    table[60] ^= 0xFF  # 改动名称字节，表 CRC 不再匹配
    region[8192:8192 + len(table)] = bytes(table)
    result = gpt.analyze(sp.parse_sparse(sparse_from_regions(blk, 8, {0: bytes(region)})))
    checks = {c["sector_size"]: c for c in result["sector_checks"]}
    check(checks[4096]["status"] == "invalid", f"4 KiB {checks[4096]['status']}")
    check("分区项表 CRC32 不符" in checks[4096]["reason"], "说明表 CRC 不符")


def test_outer_errors() -> None:
    print("\n[10] 外层包截断 / 校验失败")
    sample = sp.build_sample()

    def expect(code: str, data: bytes, label: str) -> None:
        try:
            sp.parse_sparse(data)
            check(False, f"{label} 应报错")
        except sp.SparseError as e:
            check(e.code == code, f"{label} code={e.code}")
            check("扇区" not in e.message or "结论" in e.message,
                  f"{label} 错误信息不携带扇区结论")

    expect("truncated_header", sample[:20], "截断头部")
    expect("truncated_chunk", sample[:-100], "截断块负载")
    expect("truncated_chunk_header", sample[:32], "截断块头")

    bad = bytearray(sample)
    bad[100] ^= 0xFF
    expect("crc_mismatch", bytes(bad), "数据翻转 → CRC 失败")

    bad = bytearray(sample)
    struct.pack_into("<I", bad, 24, 0xDEADBEEF)
    expect("crc_mismatch", bytes(bad), "错误 CRC 字段")

    try:
        sp.parse_sparse(sample + b"\x00")
    except sp.SparseError as e:
        check(e.code == "trailing_bytes", f"尾字节 code={e.code}")

    bad = bytearray(sample)
    struct.pack_into("<H", bad, 28, 0xCAC5)
    try:
        sp.parse_sparse(bytes(bad))
    except sp.SparseError as e:
        check(e.code == "unsupported_chunk_type", f"未知块类型 code={e.code}")

    bad = bytearray(sample)
    bad[0:4] = struct.pack("<I", 0x12345678)
    try:
        sp.parse_sparse(bytes(bad))
    except sp.SparseError as e:
        check(e.code == "bad_magic", f"坏魔数 code={e.code}")

    # 结构错误不应产生任何 GPT 检查结果
    try:
        sp.parse_sparse(sample[:-100])
    except sp.SparseError:
        pass


def test_missing_checksum() -> None:
    print("\n[11] image_checksum=0 → 未携带校验值")
    data = bytearray(sp.build_sample())
    struct.pack_into("<I", data, 24, 0)
    img = sp.parse_sparse(bytes(data))
    check(img.checksum_status == "absent", f"状态 {img.checksum_status}")
    check(img.checksum_scheme is None, "方案为空")
    # 仍可给出 GPT 结论（校验字段缺失不影响 GPT 判定）
    result = gpt.analyze(img)
    check(result["verdict"] == "recommend", f"结论 {result['verdict']}")


def test_file_crc_compat() -> None:
    print("\n[12] 兼容校验字段清零后整包 CRC")
    data = bytearray(sp.build_sample())
    file_crc = zlib.crc32(bytes(data[:24]))
    file_crc = zlib.crc32(b"\x00\x00\x00\x00", file_crc)
    file_crc = zlib.crc32(bytes(data[28:]), file_crc) & 0xFFFFFFFF
    struct.pack_into("<I", data, 24, file_crc)
    img = sp.parse_sparse(bytes(data))
    check(img.checksum_scheme == "sparse-file-crc32-field-zeroed",
          f"方案 {img.checksum_scheme}")


if __name__ == "__main__":
    test_sample()
    test_recommend_512()
    test_ambiguous()
    test_dont_care_unverifiable()
    test_bad_entries_range()
    test_split_partial_missing()
    test_both_invalid()
    test_header_crc_invalid()
    test_table_crc_invalid()
    test_outer_errors()
    test_missing_checksum()
    test_file_crc_compat()
    print(f"\n==== 共 {CHECKS} 项检查，失败 {len(FAILURES)} 项 ====")
    if FAILURES:
        for f in FAILURES:
            print(" -", f)
        sys.exit(1)
    print("全部通过 ✅")
