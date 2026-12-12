FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY GHOST_PAPER_All_33_Sets.zip ./GHOST_PAPER_All_33_Sets.zip

RUN useradd --create-home --shell /bin/bash ghostuser && \
    mkdir -p /app/data && \
    chown -R ghostuser:ghostuser /app

USER ghostuser

ENV PAPER_ARCHIVE_PATH=/app/GHOST_PAPER_All_33_Sets.zip \
    DATABASE_PATH=/app/data/ghost_paper.db \
    PORT=8000

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", 8000)}/api/v1/health')" || exit 1

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
