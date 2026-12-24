"""The DAG is checked for what a scheduler would trip over: does it load, and is it wired and
configured the way its docstring promises?

Airflow is not a dependency of this project, so these tests are skipped unless it is installed.
To run them in a throwaway environment (AIRFLOW_HOME keeps Airflow from creating ``~/airflow``)::

    AIRFLOW_HOME="$(mktemp -d)" uv run --isolated --no-project --python 3.13 \
        --with "apache-airflow==3.4.1" --with pytest --with-editable . \
        pytest tests/test_airflow_dag.py

The CI runs exactly this in a job of its own, with the Airflow version pinned in the workflow.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("airflow", reason="Airflow is optional, see orchestration/airflow")

DAG_FOLDER = Path(__file__).resolve().parents[1] / "orchestration" / "airflow" / "dags"

pytestmark = pytest.mark.filterwarnings("ignore")


@pytest.fixture(scope="module")
def dag() -> Any:
    from airflow.dag_processing.dagbag import DagBag

    bag = DagBag(dag_folder=str(DAG_FOLDER))
    assert bag.import_errors == {}
    assert set(bag.dags) == {"threatfeeds_refresh"}
    return bag.dags["threatfeeds_refresh"]


def test_it_never_backfills_and_never_overlaps_itself(dag: Any) -> None:
    assert dag.catchup is False
    assert dag.max_active_runs == 1
    assert dag.schedule == "17 */3 * * *"
    assert dag.default_args["retries"] == 2


def test_the_stages_run_in_order_and_health_is_the_gate(dag: Any) -> None:
    tasks = dag.task_dict
    assert set(tasks) == {"fetch", "transform", "build", "health"}
    assert tasks["transform"].upstream_task_ids == {"fetch"}
    assert tasks["build"].upstream_task_ids == {"transform"}
    assert tasks["health"].upstream_task_ids == {"build"}
    assert tasks["health"].retries == 0  # a retry cannot repair a feed
