"""Airflow 3 DAG for threatfeeds. Optional: ``threatfeeds run`` from cron does the same job.

``threatfeeds_refresh`` runs every three hours: fetch -> transform -> build -> health.

* The malware feed is regenerated about every 12 hours and declares a 12-hour expiry, so
  checking every three hours keeps our copy at most a few hours behind it. The other feeds
  change less often; a check of an unchanged feed is one conditional request.
* ``catchup=False``: a feed has no history to replay. A run "for last Tuesday" would
  download today's content, so backfilling would only produce identical checks.
* A feed that is down is an alert, not a failed task: ``fetch`` records it in the fetch log
  and the other feeds still update. The task is retried only when it could not run at all.
* ``health`` is the gate. It fails the run when any source is in ERROR (down, quarantined, or
  our copy older than twice its limit), so Airflow's own alerting reaches whoever is on call;
  it is not retried, because a retry cannot repair a feed.
* The file holds no logic and imports nothing heavy at the top (the scheduler parses it
  constantly). Each task calls one function of the library, which is tested without Airflow.

Deployment: install the ``threatfeeds`` package where the tasks run and set
THREATFEEDS_DATA_DIR and THREATFEEDS_CATALOG to absolute paths (a worker does not start in the
project folder). THREATFEEDS_WEBHOOK_URL, if set, receives WARN and ERROR events as they occur.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from airflow.sdk import dag, task
from airflow.sdk.exceptions import AirflowFailException

if TYPE_CHECKING:
    from threatfeeds.events import EventLog
    from threatfeeds.pipeline import Settings

DEFAULT_ARGS = {
    "retries": 2,
    "retry_delay": timedelta(minutes=5),
    "retry_exponential_backoff": True,
}


def _events(stage: str) -> tuple[Settings, EventLog]:
    from threatfeeds.events import EventLog, webhook_from_env
    from threatfeeds.pipeline import Settings, new_run_id

    settings = Settings.resolve()
    run_id = f"{new_run_id(datetime.now(UTC))}-airflow-{stage}"
    return settings, EventLog.for_run(settings.layout.logs, run_id, webhook_from_env())


@dag(
    dag_id="threatfeeds_refresh",
    schedule="17 */3 * * *",
    start_date=datetime(2026, 12, 1, tzinfo=UTC),
    catchup=False,
    max_active_runs=1,
    default_args=DEFAULT_ARGS,
    tags=["threatfeeds"],
    doc_md=__doc__,
)
def threatfeeds_refresh() -> None:
    @task
    def fetch() -> dict[str, int]:
        from collections import Counter

        from threatfeeds.fetch import fetch_all

        settings, events = _events("fetch")
        with events:
            checks = fetch_all(settings.sources(), settings.layout, events)
        return dict(Counter(c.status for c in checks))

    @task
    def transform() -> int:
        from threatfeeds.transform import transform_all

        settings, events = _events("transform")
        with events:
            return len(transform_all(settings.sources(), settings.layout, events))

    @task
    def build() -> dict[str, int]:
        from threatfeeds.pipeline import Settings, blocklist_counts
        from threatfeeds.warehouse import build as build_warehouse

        settings = Settings.resolve()
        build_warehouse(settings.layout)
        return blocklist_counts(settings.layout)

    @task(retries=0)
    def health() -> int:
        from threatfeeds.pipeline import health as current_health
        from threatfeeds.pipeline import report_alerts

        settings, events = _events("health")
        healths, alerts = current_health(settings)
        with events:
            report_alerts(events, alerts)
        errors = [f"{a.source}: {a.message}" for a in alerts if a.level == "ERROR"]
        if errors:
            raise AirflowFailException("Sources in error: " + "; ".join(errors))
        return len(healths)

    fetch() >> transform() >> build() >> health()


threatfeeds_refresh()
