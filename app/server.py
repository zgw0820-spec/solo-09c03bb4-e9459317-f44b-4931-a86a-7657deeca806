"""零第三方依赖的网页服务：上传 sparse 包、双规格 GPT 核验、临时下载。

启动：
    python3 -m app.server          （仓库根目录，数据目录 ./data）
    docker compose up --build

磁盘与内存约束：
  * 上传包仅保存一次到 <DATA_DIR>/uploads/<id>/source.sparse；核验过程中
    不写任何临时文件、不展开逻辑镜像、不生成解稀疏副本。
  * 分析时只读取少量字节（≤1 个扇区的头部 + ≤16 KiB 分区项表），
    支持的稀疏包 < 1 MiB、逻辑镜像 512 MiB 时，进程 RSS 增量远小于 64 MiB。
  * 上传包保留用于“下载原包”，页面显示“清理本批文件”后可删除。

核验在内存中按需读取，不写任何临时文件；上传包保留在磁盘上，
页面可显式“清理本批文件”。
"""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

try:
    from . import gpt as gpt_mod
    from . import sparse as sp
except ImportError:  # pragma: no cover - 允许直接 python app/server.py
    import gpt as gpt_mod  # type: ignore
    import sparse as sp  # type: ignore


ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
DATA_DIR = Path(os.environ.get("DATA_DIR", str(ROOT / "data")))
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8000"))
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", str(256 * 1024 * 1024)))
MAX_LOGICAL_BYTES = int(os.environ.get(
    "MAX_LOGICAL_BYTES", str(sp.DEFAULT_MAX_LOGICAL_BYTES)))

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/static/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/favicon.ico": (None, None),
}

_lock = threading.Lock()
BATCHES: dict[str, "Batch"] = {}
SAMPLE_CACHE: bytes | None = None


class Batch:
    """一次核验作业：内存中保留上传包字节，磁盘上保存同一份上传包。"""

    def __init__(self, bid: str, source_name: str, source_path: Path,
                 data: bytes, img: sp.SparseImage, result: dict):
        self.id = bid
        self.source_name = source_name
        self.source_path = source_path
        self.data = data
        self.img = img
        self.result = result
        self.created_at = time.time()
        self.deleted = False

    def to_json(self) -> dict:
        return {
            "batch_id": self.id,
            "source_name": self.source_name,
            "source_size": len(self.data),
            "source_size_human": sp.human_bytes(len(self.data)),
            "created_at": self.created_at,
            "source_sha256": self.img.sha256,
            "storage": {
                "source_bytes": 0 if self.deleted else len(self.data),
                "deleted": self.deleted,
                "extra_files": [],
                "extra_disk_bytes": 0,
                "note": "核验期间除上传包外不落任何文件（无逻辑镜像、无临时文件）。",
            },
            "outer": sp.outer_summary(self.img),
            **self.result,
        }


def _make_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _build_sample() -> bytes:
    global SAMPLE_CACHE
    if SAMPLE_CACHE is None:
        SAMPLE_CACHE = sp.build_sample()
    return SAMPLE_CACHE


# ---------------------------------------------------------------------------
# multipart 解析（仅标准库，二进制安全）
# ---------------------------------------------------------------------------

def parse_multipart(body: bytes, content_type: str) -> dict[str, tuple[str, bytes]]:
    """返回 {字段名: (filename 或 '', 内容)}；同名文件取第一个。"""
    m = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', content_type)
    if not m:
        raise sp.SparseError("bad_request", "multipart 请求缺少 boundary。", status=400)
    boundary = (m.group(1) or m.group(2)).strip().encode("ascii")
    marker = b"--" + boundary
    fields: dict[str, tuple[str, bytes]] = {}

    for seg in body.split(marker)[1:]:
        if seg.startswith(b"--"):
            break
        if seg.startswith(b"\r\n"):
            seg = seg[2:]
        header_end = seg.find(b"\r\n\r\n")
        if header_end < 0:
            continue
        header_blob = seg[:header_end].decode("latin-1", errors="replace")
        content = seg[header_end + 4:]
        if content.endswith(b"\r\n"):
            content = content[:-2]
        name_m = re.search(r'name="([^"]*)"', header_blob)
        if not name_m:
            continue
        name = name_m.group(1)
        fn_m = re.search(r'filename="([^"]*)"', header_blob)
        filename = fn_m.group(1) if fn_m else ""
        if name not in fields:
            fields[name] = (filename, content)
    return fields


# ---------------------------------------------------------------------------
# 核验
# ---------------------------------------------------------------------------

def analyze_bytes(data: bytes, source_name: str) -> tuple[sp.SparseImage, dict]:
    """解析外层包并按两种扇区规格核验；外层问题抛 SparseError。"""
    img = sp.parse_sparse(data, MAX_LOGICAL_BYTES)
    result = gpt_mod.analyze(img)
    result["outer"] = sp.outer_summary(img)
    result["source"] = {"name": source_name, "size": len(data),
                        "size_human": sp.human_bytes(len(data))}
    return img, result


# ---------------------------------------------------------------------------
# HTTP Handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "SparseGptInspector/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        try:
            print(f"[{self.log_date_time_string()}] {self.address_string()} {fmt % args}",
                  flush=True)
        except Exception:
            pass

    # ---- 响应辅助 ----
    def _send_json(self, status: int, obj: dict) -> None:
        payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _send_error(self, err: sp.SparseError) -> None:
        self._send_json(err.status, {
            "error": {"code": err.code, "message": err.message, "detail": err.detail}
        })

    def _send_bytes(self, status: int, data: bytes, content_type: str,
                    extra_headers: list[tuple[str, str]] | None = None,
                    head_only: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD" and not head_only:
            self.wfile.write(data)

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise sp.SparseError("bad_request", "Content-Length 非法。")
        if length < 0:
            raise sp.SparseError("bad_request", "Content-Length 非法。")
        if length > MAX_UPLOAD_BYTES + 1024 * 1024:
            raise sp.SparseError(
                "upload_too_large",
                f"上传体 {length} 字节超过服务端上限 {MAX_UPLOAD_BYTES} 字节。",
                status=413, detail={"limit_bytes": MAX_UPLOAD_BYTES})
        if length == 0:
            return b""
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(1 << 20, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _get_batch(self, bid: str) -> Batch | None:
        with _lock:
            return BATCHES.get(bid)

    def _not_found_batch(self) -> None:
        self._send_json(404, {"error": {"code": "batch_not_found",
                                        "message": "批次不存在或服务已重启，请重新上传。"}})

    # ---- 路由 ----
    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        try:
            parsed = urlparse(self.path)
            path = parsed.path

            if path in STATIC_FILES:
                self._serve_static(path)
                return
            if path == "/api/health":
                self._send_json(200, {
                    "ok": True,
                    "service": "sparse-gpt-sector-inspector",
                    "version": "1.0.0",
                    "sector_sizes": list(gpt_mod.SECTOR_SIZES),
                    "max_upload_bytes": MAX_UPLOAD_BYTES,
                    "max_logical_bytes": MAX_LOGICAL_BYTES,
                    "batch_count": len(BATCHES),
                })
                return
            if path == "/api/sample":
                data = _build_sample()
                fname = sp.SAMPLE_FILENAME
                self._send_bytes(200, data, "application/octet-stream", [
                    ("Content-Disposition",
                     f'attachment; filename="{fname}"; filename*=UTF-8\'\'{quote(fname)}'),
                    ("Cache-Control", "no-store"),
                ])
                return
            if path == "/api/sample/meta":
                data = _build_sample()
                img, result = analyze_bytes(data, sp.SAMPLE_FILENAME)
                self._send_json(200, {
                    "ok": True,
                    "filename": sp.SAMPLE_FILENAME,
                    "size": len(data),
                    **result,
                })
                return

            m = re.fullmatch(r"/api/batches/([A-Za-z0-9_-]+)", path)
            if m:
                batch = self._get_batch(m.group(1))
                if batch is None:
                    self._not_found_batch()
                    return
                self._send_json(200, batch.to_json())
                return

            m = re.fullmatch(
                r"/api/batches/([A-Za-z0-9_-]+)/download/(source|original)", path)
            if m:
                batch = self._get_batch(m.group(1))
                if batch is None or batch.deleted:
                    self._not_found_batch()
                    return
                fname = batch.source_name or "source.sparse"
                self._send_bytes(200, batch.data, "application/octet-stream", [
                    ("Content-Disposition",
                     f'attachment; filename="{Path(fname).name}"; '
                     f"filename*=UTF-8''{quote(Path(fname).name)}"),
                    ("Cache-Control", "no-store"),
                ])
                return

            if path == "/api/batches":
                with _lock:
                    items = [{"batch_id": b.id, "source_name": b.source_name,
                              "source_size": len(b.data),
                              "verdict": b.result.get("verdict"),
                              "created_at": b.created_at, "deleted": b.deleted}
                             for b in sorted(BATCHES.values(),
                                             key=lambda x: x.created_at, reverse=True)]
                self._send_json(200, {"batches": items})
                return

            self._send_json(404, {"error": {"code": "not_found",
                                            "message": f"路径 {path} 不存在。"}})
        except sp.SparseError as e:
            self._send_error(e)
        except BrokenPipeError:
            pass
        except Exception as e:  # noqa: BLE001
            self._internal_error(e)

    def do_POST(self) -> None:
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            if path != "/api/batches":
                self._send_json(404, {"error": {"code": "not_found",
                                                "message": f"路径 {path} 不存在。"}})
                return
            body = self._read_body()
            ct = self.headers.get("Content-Type", "")

            if ct.lower().startswith("multipart/form-data"):
                fields = parse_multipart(body, ct)
                file_part = fields.get("file")
                if file_part is None:
                    for _name, part in fields.items():
                        if part[0]:
                            file_part = part
                            break
                if file_part is None:
                    raise sp.SparseError(
                        "missing_file",
                        "表单中没有上传文件字段（需要名为 file 的文件字段）。",
                        detail={"field": "file"})
                filename, data = file_part
                source_name = Path(unquote(filename)).name if filename else "upload.sparse"
            else:
                data = body
                source_name = Path(unquote(
                    self.headers.get("X-Filename") or "upload.sparse")).name
                if not source_name:
                    source_name = "upload.sparse"

            if not data:
                raise sp.SparseError("empty_file", "上传文件为空（0 字节）。")

            self._create_batch(data, source_name)
        except sp.SparseError as e:
            self._send_error(e)
        except BrokenPipeError:
            pass
        except Exception as e:  # noqa: BLE001
            self._internal_error(e)

    def do_DELETE(self) -> None:
        try:
            m = re.fullmatch(r"/api/batches/([A-Za-z0-9_-]+)", urlparse(self.path).path)
            if not m:
                self._send_json(404, {"error": {"code": "not_found",
                                                "message": "路径不存在。"}})
                return
            bid = m.group(1)
            with _lock:
                batch = BATCHES.get(bid)
            if batch is None:
                self._not_found_batch()
                return
            try:
                batch.source_path.unlink(missing_ok=True)
                batch.source_path.parent.rmdir()
            except OSError:
                pass
            batch.deleted = True
            with _lock:
                BATCHES.pop(bid, None)
            self._send_json(200, {"ok": True, "batch_id": bid, "deleted": True})
        except BrokenPipeError:
            pass
        except Exception as e:  # noqa: BLE001
            self._internal_error(e)

    def _internal_error(self, e: Exception) -> None:
        try:
            print("internal error:\n" + traceback.format_exc(), flush=True)
            self._send_json(500, {"error": {"code": "internal_error",
                                            "message": f"服务内部错误：{e}"}})
        except Exception:
            pass

    # ---- 业务动作 ----
    def _create_batch(self, data: bytes, source_name: str) -> None:
        # 先核验后落盘：外层包有任何问题都不创建批次、不留文件。
        img, result = analyze_bytes(data, source_name)

        bid = secrets.token_hex(8)
        _make_dirs()
        batch_dir = DATA_DIR / "uploads" / bid
        batch_dir.mkdir(parents=True, exist_ok=True)
        source_path = batch_dir / "source.sparse"
        source_path.write_bytes(data)

        batch = Batch(bid, source_name, source_path, data, img, result)
        with _lock:
            BATCHES[bid] = batch
        print(f"[batch {bid}] {source_name} {len(data)}B verdict={result['verdict']}",
              flush=True)
        self._send_json(200, batch.to_json())

    def _serve_static(self, path: str) -> None:
        rel, ctype = STATIC_FILES[path]
        if rel is None:
            self.send_response(204)
            self.end_headers()
            return
        fpath = STATIC_DIR / rel
        try:
            data = fpath.read_bytes()
        except FileNotFoundError:
            self._send_json(404, {"error": {"code": "missing_static",
                                            "message": f"静态资源 {rel} 缺失。"}})
            return
        self._send_bytes(200, data, ctype, [("Cache-Control", "no-cache")])


def main() -> None:
    _make_dirs()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"sparse GPT 扇区核验服务已启动: http://{HOST}:{PORT}", flush=True)
    print(f"  DATA_DIR={DATA_DIR}  MAX_UPLOAD_BYTES={MAX_UPLOAD_BYTES}  "
          f"MAX_LOGICAL_BYTES={MAX_LOGICAL_BYTES}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n收到中断，关闭服务。", flush=True)
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
