FROM node:20-alpine AS frontend-builder
WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ .
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY adapters/ ./adapters/
COPY agents/ ./agents/
COPY app/ ./app/
COPY audit/ ./audit/
COPY config/ ./config/
COPY demo_data/ ./demo_data/
COPY engine/ ./engine/
COPY policy/ ./policy/
COPY scanner/ ./scanner/
COPY --from=frontend-builder /frontend/dist /app/frontend/dist

# Compile Python source to bytecode (.pyc) and remove .py source files inside the runtime image
RUN python -m compileall -b adapters agents app audit engine policy scanner \
    && find adapters agents app audit engine policy scanner -name "*.py" -delete \
    && find adapters agents app audit engine policy scanner -name "__pycache__" -exec rm -rf {} + \
    && useradd -m appuser && mkdir -p /app/audit_logs && chown -R appuser:appuser /app

USER appuser
EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.api:app --host 0.0.0.0 --port ${PORT:-8000}"]
