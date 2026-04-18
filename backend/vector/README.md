# Vector.dev Integration

This folder contains optional real-time ingest support for TraceMatrix.

## What it does

- Collects live host logs (journald/syslog/auth logs) with Vector.
- Sends events to `POST /api/ingest/vector/events`.
- Writes a local JSONL archive in `backend/vector/archive/`.
- Backend normalizes/stores events and merges them into:
  - `GET /api/scrape/historical-data`
  - `GET /api/events/metadata`
  - `POST /api/scrape/start` (optional merge)

## Quick start (Linux)

1. Ensure backend is running on `http://127.0.0.1:5006`.
2. Copy config:
   - `cp backend/vector/vector.toml.example backend/vector/vector.toml`
3. Optional auth token:
   - Set same `VECTOR_INGEST_TOKEN` in `backend/.env` and shell.
4. Start Vector:
   - `./backend/vector/start_vector_linux.sh`

## Status endpoint

- `GET /api/ingest/vector/status`
