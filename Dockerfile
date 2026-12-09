# Android sparse v1.0 · GPT 扇区规格核验 —— 仅 Python 标准库
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DATA_DIR=/data \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app

COPY app/ ./app/

RUN mkdir -p /data && \
    python -c "from app import sparse, gpt; s=sparse.build_sample(); \
img=sparse.parse_sparse(s); r=gpt.analyze(img); \
assert r['verdict']=='recommend' and r['recommended_sector_size']==4096, r; \
print('gpt self-check ok:', len(s), 'bytes, logical', img.logical_size)"

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=3s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3).status==200 else 1)"

CMD ["python", "-m", "app.server"]
