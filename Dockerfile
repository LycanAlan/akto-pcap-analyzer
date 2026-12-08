# 1) build the React UI
FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# 2) API + built UI in one small image
FROM python:3.12-slim
WORKDIR /app
COPY backend/requirements.txt backend/
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/ backend/
COPY samples/ samples/
COPY --from=ui /ui/dist static/
RUN useradd --create-home app
USER app
ENV PORT=8000
EXPOSE 8000
CMD uvicorn backend.app:app --host 0.0.0.0 --port $PORT --proxy-headers
