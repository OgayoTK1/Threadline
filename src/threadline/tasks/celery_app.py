"""One Celery app, queue routing and beat schedule (TAD section 3).

The app deliberately includes no handler modules. Each worker process names its own
with ``--include`` (TAD section 3: worker-ai imports only ``tasks.ai_tasks``), so the AI
worker never loads engine, connectors or security code.
"""

from __future__ import annotations

from typing import Any

from celery import Celery
from celery.signals import beat_init, celeryd_after_setup, setup_logging

from threadline.core.logging import configure_logging
from threadline.core.settings import get_settings, require_secret_files

QUEUE_RUNS = "runs"
QUEUE_PROFILING = "profiling"
QUEUE_AI = "ai"

SIX_HOURS_S = 6 * 60 * 60

app = Celery("threadline", broker=get_settings().redis_url)

app.conf.update(
    # Execution section 7: ack after the task finishes; redeliver if the worker dies.
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    broker_transport_options={"visibility_timeout": SIX_HOURS_S},
    # Redis is a broker only (AD-03): task status lives in meta.async_tasks.
    task_ignore_result=True,
    task_default_queue=QUEUE_RUNS,
    task_routes={
        "threadline.tasks.run_tasks.*": {"queue": QUEUE_RUNS},
        "threadline.tasks.profiling_tasks.*": {"queue": QUEUE_PROFILING},
        "threadline.tasks.ai_tasks.*": {"queue": QUEUE_AI},
    },
    # scheduler_tick and watchdog_tick join the schedule in Phase 3 (P3-04, P3-05).
    beat_schedule={},
    timezone="UTC",
    enable_utc=True,
    worker_hijack_root_logger=False,
)

# ---------------------------------------------------------------- process start-up
# Worker hostnames are set in compose.yaml ("runs@%h", "ai@%h"), so each process can log
# under its compose service name (Operations section 3: every line has "service").


@setup_logging.connect
def _replace_celery_logging(**_: Any) -> None:
    # Connecting this signal stops Celery installing its own handlers; JSON from the start.
    configure_logging(service="celery", level=get_settings().log_level)


@celeryd_after_setup.connect
def _worker_start(sender: str, **_: Any) -> None:
    role = sender.split("@", 1)[0]
    settings = get_settings()
    if role == "runs":
        # Operations section 2: worker-runs holds the master key; worker-ai must not.
        require_secret_files(settings, "kek_file")
    configure_logging(service=f"worker-{role}", level=settings.log_level)


@beat_init.connect
def _beat_start(**_: Any) -> None:
    configure_logging(service="beat", level=get_settings().log_level)
