# Android sparse v1.0 · GPT 扇区规格核验

档案库里只剩整盘 Android sparse v1.0 烧录包，检修员要用磁盘工具查看分区，
却不知道原盘按 **512 B** 还是 **4 KiB** 扇区格式化。本应用上传 sparse 包后，
分别按两种扇区规格检查主 GPT 头部、分区项表与各自的 CRC32，给出：

- 每种规格的结论：**有效 / 无效 / 无法核实**；
- 只有当一种规格有效、另一种确认无效时，**推荐扇区规格**，并列出分区名
  与字节范围；
- 两种都有效时**提示歧义**；
- 外层 sparse 包截断或校验失败时，只说明原因，**不给规格结论**。

技术栈：**Python 3.11 标准库零第三方依赖** + 原生 HTML/CSS/JS；
提供 `Dockerfile` 与 `docker-compose.yml`，一条命令启动。

## 快速开始（Docker Compose）

```bash
docker compose up --build
# 浏览器打开 http://localhost:8000
```

- 宿主机端口可用 `HOST_PORT` 覆盖：`HOST_PORT=9000 docker compose up --build`
- 上传包保存在命名卷 `sparse-gpt-data` 的 `/data/uploads/<batch_id>/source.sparse`。
- 健康检查：`GET /api/health`。

## 本地直接运行（无需安装依赖）

```bash
python3 -m app.server
# 或
DATA_DIR=/tmp/sparse-data PORT=8123 python3 -m app.server
```

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | 监听地址 |
| `PORT` | `8000` | 监听端口 |
| `DATA_DIR` | 仓库下 `data/` | 上传包落盘目录 |
| `MAX_UPLOAD_BYTES` | `268435456`（256 MiB） | 上传请求体上限 |
| `MAX_LOGICAL_BYTES` | `536870912`（512 MiB） | 解稀疏后逻辑镜像长度上限 |

## 页面功能

1. 拖拽/选择 sparse 包，点“上传并核验扇区规格”。
2. 结果区先展示外层包信息（版本、块大小、逻辑长度、块数、块类型、头部
   CRC32 与校验方案、SHA-256）。
3. 两张规格卡片分别显示 **512 B** 与 **4 KiB** 的判定、原因、头部字段、
   分区项表范围与 CRC 计算值；标出 DONT_CARE 缺失区间。
4. 给出结论横幅：推荐规格 + 分区列表（名称、LBA 范围、字节范围与大小）、
   歧义、或无法给出结论。
5. 可下载原包、清理本批文件。

“⚡ 用样包试核验”会加载内置样包：逻辑镜像 512 MiB、sparse 包约 24 KiB，
GPT 按 4 KiB 扇区写入 → 推荐 **4096 B** 并列出 `boot` / `system` / `vendor`
三个分区。仓库内同一份样包在
[`samples/sample-gpt-4k-sparse-v1.sparse`](samples/sample-gpt-4k-sparse-v1.sparse)。

## 判定口径

### 主 GPT 头部（每种规格独立）

- 主 GPT 头位于 **LBA 1**，即逻辑字节偏移 = 扇区大小（512 或 4096）。
- 检查签名 `EFI PART`、`current_lba == 1`、`size_of_header ∈ [92, 扇区大小]`。
- 头部 CRC32：把记录 CRC 的 4 字节清零后对 `size_of_header` 字节重算，
  与头部记录值比较（zlib/IEEE 802.3）。
- 头部所需字节若被 sparse `DONT_CARE` 跳过：**无法核实**（不判无效）。
  但若已读到的字节确凿不符（例如签名错误），仍判**无效**。

### 分区项表

- 从头部读取表所在 LBA、项数与项大小。
- 支持最多 **128 项、每项 128 字节**（即 16 KiB）。
- 以下情况该规格为**无法核实**，不判无效：
  - 声明项数超过 128；
  - 项大小不是 128；
  - 表超出逻辑镜像；
  - 表所需字节含 `DONT_CARE` 缺失。
- 其余情况读取整表计算 CRC32，与头部 `partition_entry_array_crc32` 比对；
  不符则**无效**。

### 结论规则

| 情况 | 结论 |
| --- | --- |
| 一规格有效、另一规格确认无效 | `recommend`：推荐扇区规格并列出分区 |
| 两规格都有效 | `ambiguous`：提示歧义，不推荐 |
| 任一规格无法核实（且无一有效） | `undetermined`：不给结论 |
| 一规格有效、另一规格无法核实 | `undetermined`：不给结论 |
| 两规格都确认无效 | `neither`：不给结论 |

分区名称与字节范围来自 GPT 分区项（UTF-16LE 名称、`first_lba`/`last_lba`
按推荐扇区规格换算为字节区间 `[start, end)`）。

### 外层包错误（只说明原因，不给结论）

返回统一的 JSON：

```json
{ "error": { "code": "crc_mismatch", "message": "中文原因…", "detail": { } } }
```

常见 `code`：`truncated_header`、`truncated_chunk_header`、`truncated_chunk`、
`bad_magic`、`unsupported_version`、`bad_header_size`、`bad_chunk_header_size`、
`bad_block_size`、`bad_chunk`、`bad_chunk_size`、`block_overflow`、
`block_count_mismatch`、`trailing_bytes`、`unsupported_chunk_type`、
`crc_mismatch`、`image_too_large`（413）、`upload_too_large`（413）、
`empty_file`、`missing_file`。

`image_checksum == 0` 不拒绝：外层标为“未携带校验值”，GPT 核验照常进行。
同时兼容“校验字段清零后对整个 sparse 文件求 CRC32”的自制约定
（`sparse-file-crc32-field-zeroed`）。

## 资源约束

- 逻辑镜像为 512 MiB、上传包小于 1 MiB 时：
  - 核验只按需读取头部（≤ 1 个扇区）与分区项表（≤ 16 KiB），**不展开**
    整个逻辑镜像、不生成解稀疏副本；
  - 核验期间除上传包外**不落任何文件**（无临时文件），
    `storage.extra_disk_bytes` 恒为 0；
  - 进程峰值 RSS 较上传前增量远小于 64 MiB（实测约数百 KiB 量级）。
- 上传包仅保存一次，页面可显式清理。

## HTTP API

| 方法/路径 | 说明 |
| --- | --- |
| `GET /` | 网页 |
| `GET /static/app.js`、`/static/styles.css` | 前端资源 |
| `GET /api/health` | 健康检查 |
| `GET /api/sample` | 下载内置样包 |
| `GET /api/sample/meta` | 样包核验结果 JSON |
| `POST /api/batches` | 上传并核验：`multipart/form-data` 字段 `file`，也接受 `application/octet-stream`（`X-Filename` 可选） |
| `GET /api/batches` | 批次列表（内存态） |
| `GET /api/batches/<id>` | 核验结果 JSON |
| `GET /api/batches/<id>/download/source` | 下载原上传包 |
| `DELETE /api/batches/<id>` | 删除该批上传包 |

curl 示例：

```bash
curl -X POST -F "file=@samples/sample-gpt-4k-sparse-v1.sparse" \
  http://localhost:8000/api/batches
# → verdict=recommend, recommended_sector_size=4096, partitions=[boot, system, vendor]
```

## 自测

```bash
python3 -B tests/verify_gpt.py      # 68 项解析/CRC/双规格判定/边界检查
python3 -B scripts/dump_sample.py   # 重新生成仓库样包
```

## 目录结构

```
app/
  __init__.py
  sparse.py          # sparse 解析/外层 CRC/按需逻辑镜像读取/样包生成
  gpt.py             # 512 B 与 4 KiB 双规格 GPT 头部/分区项表核验与结论
  server.py          # 标准库 HTTP 服务与批次路由
  static/
    index.html       # 单页界面（中文）
    app.js           # 上传、规格卡片、结论与分区列表
    styles.css
samples/
  sample-gpt-4k-sparse-v1.sparse
scripts/
  dump_sample.py
tests/
  verify_gpt.py
Dockerfile
docker-compose.yml
requirements.txt     # 无第三方依赖
```
