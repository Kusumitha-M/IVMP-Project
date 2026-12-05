"""Celery application (Phase 2). Start with:
    celery -A app.workers.celery_app worker -l info      and      celery -A app.workers.celery_app beat -l info
"""
from __future__ import annotations

from celery import Celery
from celery.schedules import crontab

from app.core.config import get_settings
from app.workers import tasks

celery_app = Celery("ivmp", broker=get_settings().redis_url, backend=get_settings().redis_url)
celery_app.conf.update(task_serializer="json", result_serializer="json", accept_content=["json"], timezone="UTC",
                       task_acks_late=True, worker_prefetch_multiplier=1, result_expires=86400)

for _name, _fn in tasks.JOBS.items():
    celery_app.task(name=f"ivmp.{_name}", bind=False)(_fn)

celery_app.conf.beat_schedule = {
    "sync-feeds-daily": {"task": "ivmp.sync_feeds", "schedule": crontab(hour=2, minute=0)},
    "rescore-after-feeds": {"task": "ivmp.rescore_all", "schedule": crontab(hour=3, minute=0)},
    "daily-sla-acceptance-anomaly": {"task": "ivmp.daily", "schedule": crontab(hour=6, minute=0)},
}
