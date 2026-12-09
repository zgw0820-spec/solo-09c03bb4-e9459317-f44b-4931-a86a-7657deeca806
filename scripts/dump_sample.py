#!/usr/bin/env python3
"""生成随仓库附带的样包 samples/sample-gpt-4k-sparse-v1.sparse。

/api/sample 与本脚本调用同一个 app.sparse.build_sample()，字节完全一致。

用法（仓库根目录）：python3 scripts/dump_sample.py [输出路径]
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import gpt, sparse as sp  # noqa: E402


def main() -> int:
    out_path = (Path(sys.argv[1]) if len(sys.argv) > 1
                else ROOT / "samples" / sp.SAMPLE_FILENAME)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    data = sp.build_sample()
    img = sp.parse_sparse(data)
    result = gpt.analyze(img)
    out_path.write_bytes(data)
    print(f"wrote {out_path} ({len(data)} bytes)")
    print(f"logical={img.logical_size} blocks={img.total_blocks} "
          f"block_size={img.block_size} crc=0x{img.image_checksum:08X} "
          f"scheme={img.checksum_scheme}")
    print(f"verdict={result['verdict']} "
          f"recommended={result['recommended_sector_size']}")
    for c in result["sector_checks"]:
        print(f"  {c['label']}: {c['status']} — {c['reason']}")
    for p in result["partitions"]:
        print(f"  partition {p['name']}: bytes [{p['start_byte']}, {p['end_byte']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
