"""Vercel Python entrypoint — any file under /api exposing an ASGI `app` is
auto-detected as a serverless function. The real app lives in vercel_app/main.py
(it combines detection/gateway/ingestion/admin into one ASGI app since Vercel
needs a single entrypoint, unlike docker-compose's four separate services)."""
from vercel_app.main import app
