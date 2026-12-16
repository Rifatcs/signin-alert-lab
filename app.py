import sqlite3

import streamlit as st

from decisions import (
    CONFIDENCE_LEVELS, STATUSES, add_note, initialize_decisions,
    read_activity, read_decision, save_decision,
)
from evaluation_page import show_evaluation
from signins import FAILURE_THRESHOLD, RULE_ID, WINDOW, read_queue, replay

from timeline import EMAIL_LOOKBACK_MINUTES, load_email_events, read_timeline

st.set_page_config(page_title="Sign-in Alert Queue")
st.sidebar.header("Navigation")
page = st.sidebar.radio("Page", ("Alert queue", "Evaluation"))

if page == "Evaluation":
    st.title("Sign-in Alert Lab")
    show_evaluation()
    st.stop()

st.title("Sign-in Alert Queue")
st.caption("Synthetic sign-in and email logs · timestamps in UTC")

try:
    replay()
    initialize_decisions()
    email_count = load_email_events()
    event_count, alerts = read_queue()
except (OSError, ValueError, sqlite3.Error) as error:
    st.error(f"Could not load the synthetic sign-in events. {error}")
    st.stop()

events_metric, email_metric, alerts_metric = st.columns(3)
events_metric.metric("Sign-in events", event_count)
email_metric.metric("Email events", email_count)
alerts_metric.metric("Alerts", len(alerts))

st.subheader("Alert queue")
if not alerts:
    st.info("No sign-ins matched the detection rule.")
    st.stop()

st.dataframe(
    [{key: value for key, value in alert.items() if key != "trigger_event_id"} for alert in alerts],
    hide_index=True,
    column_config={
        "alert_id": "Alert", "status": "Status", "timestamp_utc": "Time (UTC)",
        "account": "Account", "device": "Device",
    },
)
alert_id = st.selectbox("Inspect an alert", [alert["alert_id"] for alert in alerts])
evidence = read_timeline(alert_id)
failures = sum(row["source"] == "Sign-in" and row["event"] == "FAILURE" for row in evidence)

st.subheader("Detection evidence")
st.write(
    f"{RULE_ID} matched {failures} failed sign-ins for the same account, followed by a successful "
    "sign-in on a device that had no prior successful sign-ins for that account."
)
st.caption(
    f"Threshold: {FAILURE_THRESHOLD} or more failures in the prior "
    f"{int(WINDOW.total_seconds() / 60)} minutes. This alert calls for review."
)
st.subheader("Investigation timeline")
st.caption(
    f"Phishing reports are linked for the same account in the {EMAIL_LOOKBACK_MINUTES} minutes "
    "before the first failed sign-in in this alert. A link shows overlap in account and timing."
)
if not any(row["source"] == "Email" for row in evidence):
    st.info("No phishing reports matched the account and time window.")
st.dataframe(evidence, hide_index=True, column_config={
    "event_id": "Event ID", "timestamp_utc": "Time (UTC)", "source": "Source",
    "event": "Event", "account": "Account", "detail": "Detail",
})

st.subheader("Case decision")
decision = read_decision(alert_id)
if st.session_state.pop("saved_alert", None) == alert_id:
    st.success("Case decision saved.")
if decision:
    st.caption(f"Last saved {decision['updated_at']} UTC")

with st.form(f"decision_{alert_id}"):
    status = st.selectbox(
        "Status", STATUSES, index=STATUSES.index(decision["status"]) if decision else None,
        key=f"status_{alert_id}",
    )
    confidence = st.radio(
        "Confidence", CONFIDENCE_LEVELS,
        index=CONFIDENCE_LEVELS.index(decision["confidence"]) if decision else None,
        horizontal=True, key=f"confidence_{alert_id}",
    )
    reasoning = st.text_area(
        "Reasoning", value=decision["reasoning"] if decision else "",
        placeholder="What evidence supports this status? What is still uncertain?",
        key=f"reasoning_{alert_id}",
    )
    submitted = st.form_submit_button("Save case decision", type="primary")

if submitted:
    try:
        save_decision(alert_id, status, confidence, reasoning)
    except ValueError as error:
        st.warning(str(error))
    except sqlite3.Error:
        st.error("The case decision could not be saved. Try again.")
    else:
        st.session_state["saved_alert"] = alert_id
        st.rerun()


st.subheader("Case activity history")
st.caption("History is shown in the order actions were recorded. Times are in UTC.")
if st.session_state.pop("noted_alert", None) == alert_id:
    st.success("Analyst note saved.")

for entry in read_activity(alert_id):
    kind = entry["kind"]
    time = entry["occurred_at"] or "Time unavailable"
    if kind == "created":
        label = "Alert created · New"
    elif kind == "status_changed":
        label = f"Status changed · {entry['from_status']} → {entry['to_status']}"
    elif kind == "imported_decision":
        label = f"Earlier saved decision · {entry['to_status']}"
    elif kind == "decision":
        label = f"Decision updated · {entry['to_status']}"
    else:
        label = "Analyst note"

    if kind == "created":
        st.write(f"**{label}** · {time}")
        if entry["occurred_at"] is None:
            st.caption("This alert existed before activity logging was enabled.")
    else:
        with st.expander(f"{label} · {time}", expanded=True):
            if entry["confidence"]:
                st.caption(f"Confidence: {entry['confidence']}")
            st.text(entry["note"])

with st.form(f"note_{alert_id}", clear_on_submit=True):
    analyst_note = st.text_area("Analyst note", placeholder="What did you observe, verify, or follow up on?")
    note_submitted = st.form_submit_button("Save analyst note")

if note_submitted:
    try:
        add_note(alert_id, analyst_note)
    except ValueError as error:
        st.warning(str(error))
    except sqlite3.Error:
        st.error("The analyst note could not be saved. Try again.")
    else:
        st.session_state["noted_alert"] = alert_id
        st.rerun()

