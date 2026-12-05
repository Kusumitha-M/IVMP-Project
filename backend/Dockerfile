# IVMP backend image (API, Celery worker and beat use the same image). Build context = repository root:
#   docker build -f backend/Dockerfile -t ivmp-backend .
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUTF8=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/backend:/app/ml/src \
    IVMP_ML_ROOT=/app/ml \
    IVMP_MODEL_DIR=/app/ml/models \
    IVMP_STORAGE_DIR=/app/storage \
    MPLCONFIGDIR=/tmp/mpl

# libgomp1: OpenMP runtime needed by xgboost / lightgbm
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgomp1 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 ivmp

WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
COPY ml/requirements.txt ml/requirements.txt
RUN pip install -r backend/requirements.txt -r ml/requirements.txt

# shared feature/threat-intel code (same code as training -> no training/serving skew)
COPY ml/src ml/src
# trained model + evaluation report/plots shown on the ML page (small; raw data is NOT baked in)
COPY ml/models ml/models
COPY ml/reports ml/reports
COPY backend/alembic.ini backend/alembic.ini
COPY backend/alembic backend/alembic
COPY backend/app backend/app
COPY backend/scripts backend/scripts
COPY backend/docker-entrypoint.sh /usr/local/bin/ivmp-entrypoint

RUN sed -i 's/\r$//' /usr/local/bin/ivmp-entrypoint \
 && chmod 0755 /usr/local/bin/ivmp-entrypoint \
 && mkdir -p /app/storage /app/ml/data/raw \
 && chown -R ivmp:ivmp /app/storage /app/ml/data

USER ivmp
WORKDIR /app/backend
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"
ENTRYPOINT ["ivmp-entrypoint"]
CMD ["api"]
