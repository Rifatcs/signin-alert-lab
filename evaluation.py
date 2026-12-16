import csv
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from signins import ROOT, read_queue, replay

LABELS_PATH = ROOT / "evaluation-scenarios.csv"
EVENTS_PATH = ROOT / "evaluation-signins.csv"
DATASETS = {
    "Step-up holdout · 10 scenarios": (ROOT / "step-up-test-scenarios.csv", ROOT / "step-up-test-signins.csv"),
    "Fresh validation · 10 scenarios": (ROOT / "validation-scenarios.csv", ROOT / "validation-signins.csv"),
    "Holdout · 10 new scenarios": (ROOT / "holdout-scenarios.csv", ROOT / "holdout-signins.csv"),
    "Development · 9 original scenarios": (LABELS_PATH, EVENTS_PATH),
}


def evaluate(
    labels_path=LABELS_PATH, events_path=EVENTS_PATH, *,
    use_verified_setup=True, require_assigned_device=True, allow_verified_shared_step_up=True
):
    with labels_path.open(newline="", encoding="utf-8") as source:
        scenarios = list(csv.DictReader(source))
    labels_by_account = {row["account"]: row for row in scenarios}
    if (
        not scenarios
        or len(labels_by_account) != len(scenarios)
        or len({row["scenario_id"] for row in scenarios}) != len(scenarios)
        or any(row["truth"] not in {"Incident", "Benign"} for row in scenarios)
    ):
        raise ValueError("Each scenario needs a unique ID, account, and Incident or Benign label.")

    with events_path.open(newline="", encoding="utf-8") as source:
        events = list(csv.DictReader(source))
    if {row["account"] for row in events} != set(labels_by_account):
        raise ValueError("The event accounts must match the labeled scenario accounts.")
    step_up_by_account = defaultdict(list)
    for event in events:
        if event["outcome"] == "SUCCESS" and event.get("step_up_result"):
            step_up_by_account[event["account"]].append(event["step_up_result"])

    with TemporaryDirectory(prefix="signin-evaluation-") as folder:
        database = Path(folder) / "evaluation.sqlite3"
        replay(
            events_path, database, use_verified_setup=use_verified_setup,
            require_assigned_device=require_assigned_device,
            allow_verified_shared_step_up=allow_verified_shared_step_up,
        )
        _, alerts = read_queue(database)

    alerts_by_account = defaultdict(list)
    for alert in alerts:
        alerts_by_account[alert["account"]].append(alert["alert_id"])

    outcomes = {
        ("Incident", True): "Caught",
        ("Incident", False): "Missed",
        ("Benign", True): "False positive",
        ("Benign", False): "Correctly quiet",
    }
    results = []
    for scenario in scenarios:
        alert_ids = alerts_by_account[scenario["account"]]
        results.append({
            **scenario,
            "result": outcomes[(scenario["truth"], bool(alert_ids))],
            "alerts": ", ".join(alert_ids),
            "step_up_results": ", ".join(step_up_by_account[scenario["account"]]),
        })
    return results

