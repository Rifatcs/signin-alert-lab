import sqlite3
from collections import Counter

import streamlit as st

from evaluation import DATASETS, evaluate
from signins import VERIFIED_SETUP_WINDOW

RULE_OPTIONS = {
    "Original": {"use_verified_setup": False},
    "Setup exception": {"require_assigned_device": False},
    "Assigned-device exception": {"allow_verified_shared_step_up": False},
    "Shared-device step-up": {},
}


def show_evaluation():
    st.header("Detection evaluation")
    minutes = int(VERIFIED_SETUP_WINDOW.total_seconds() / 60)
    st.write(
        f"The latest rule requires a trusted setup record from the prior {minutes} minutes. "
        "A device assigned to the account qualifies for the exception. A shared device also "
        "needs a verified phishing-resistant step-up challenge on that sign-in. Unknown assignment keeps the alert."
    )

    dataset = st.selectbox("Scenario set", list(DATASETS))
    labels_path, events_path = DATASETS[dataset]
    try:
        runs = {
            name: {row["scenario_id"]: row for row in evaluate(labels_path, events_path, **options)}
            for name, options in RULE_OPTIONS.items()
        }
    except (OSError, ValueError, sqlite3.Error) as error:
        st.error(f"Could not evaluate the detection rule. {error}")
        return

    counts = {
        name: Counter(row["result"] for row in scenarios.values())
        for name, scenarios in runs.items()
    }
    outcomes = ("Caught", "Missed", "False positive", "Correctly quiet")
    st.subheader("Results by rule version")
    st.table([
        {"Outcome": outcome, **{name: totals[outcome] for name, totals in counts.items()}}
        for outcome in outcomes
    ])
    original = runs["Original"]
    st.caption(f"All four versions ran against the same {len(original)} labeled synthetic scenarios.")

    rows = [
        {
            "ID": case_id, "Scenario": row["scenario"], "Reference": row["truth"],
            **{name: cases[case_id]["result"] for name, cases in runs.items()},
        }
        for case_id, row in original.items()
    ]
    st.subheader("Scenario comparison")
    selection = st.selectbox(
        "Show scenarios", ("All scenarios", "Changed in latest refinement", "Changed across versions", *outcomes),
        help="Outcome filters include scenarios with that result in any rule version.",
    )
    if selection == "Changed in latest refinement":
        rows = [row for row in rows if row["Assigned-device exception"] != row["Shared-device step-up"]]
    elif selection == "Changed across versions":
        rows = [row for row in rows if len({row[name] for name in runs}) > 1]
    elif selection != "All scenarios":
        rows = [row for row in rows if any(row[name] == selection for name in runs)]

    if not rows:
        st.info("No scenarios match this filter.")
        return

    st.dataframe(rows, hide_index=True)
    case_id = st.selectbox(
        "Inspect scenario", [row["ID"] for row in rows],
        format_func=lambda key: f"{key} · {original[key]['scenario']}",
    )
    st.markdown("**Reference evidence**")
    st.write(original[case_id]["ground_truth"])
    signal = original[case_id]["step_up_results"].replace("PHISHING_RESISTANT_VERIFIED", "Phishing-resistant challenge verified").replace("NOT_VERIFIED", "No verified challenge")
    st.caption(f"Step-up evidence on successful sign-ins: {signal or 'None recorded'}")
    for name, cases in runs.items():
        st.caption(f"{name} alerts: {cases[case_id]['alerts'] or 'None'}")

