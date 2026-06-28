FROM python:3.11-slim

WORKDIR /app

# Install OS deps for spacy / numpy
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc g++ && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    python -m spacy download en_core_web_sm

COPY . .

ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# SERVICE_MODULE and PORT are set by docker-compose per service
ARG SERVICE_MODULE=detection.app.main:app
ENV SERVICE_MODULE=${SERVICE_MODULE}
ENV PORT=8000

CMD uvicorn ${SERVICE_MODULE} --host 0.0.0.0 --port ${PORT}
