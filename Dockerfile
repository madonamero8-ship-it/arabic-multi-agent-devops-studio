FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    STUDIO_HOST=0.0.0.0 \
    STUDIO_PORT=8080

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY web/ ./web/
COPY examples/ ./examples/

RUN useradd --create-home --shell /bin/bash studio \
    && chown -R studio:studio /app

USER studio

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)"

CMD ["python3", "-m", "devops_studio.server"]
