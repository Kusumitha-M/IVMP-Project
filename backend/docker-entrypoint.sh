#!/bin/sh
# IVMP container entrypoint.  api | worker | beat | cli <args> | <any command>
set -e

case "$1" in
  api)
    # Schema migrations run here only (worker/beat wait for the API healthcheck), so there is no migration race.
    python -m app.cli init-db
    # One process by default: login rate-limiting/lockout counters are per-process.
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*' \
         --workers "${UVICORN_WORKERS:-1}"
    ;;
  worker)
    exec celery -A app.workers.celery_app worker --loglevel INFO --concurrency "${CELERY_CONCURRENCY:-2}"
    ;;
  beat)
    exec celery -A app.workers.celery_app beat --loglevel INFO --schedule /tmp/celerybeat-schedule
    ;;
  cli)
    shift
    exec python -m app.cli "$@"
    ;;
  *)
    exec "$@"
    ;;
esac
