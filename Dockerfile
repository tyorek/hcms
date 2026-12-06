FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      nodejs npm openssh-client age ansible git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/hcms
COPY pyproject.toml README.md ./
COPY src ./src
COPY frontend ./frontend
COPY ansible ./ansible
COPY deploy ./deploy
RUN pip install --no-cache-dir . \
    && cd frontend && npm ci && npm run build
ENV HCMS_DATA_DIR=/var/lib/hcms \
    HCMS_STATIC_DIR=/opt/hcms/frontend/dist \
    HCMS_MODE=live \
    HCMS_SEED_SIMULATORS=0
EXPOSE 8741
CMD ["uvicorn", "hcms.main:app", "--host", "0.0.0.0", "--port", "8741"]
