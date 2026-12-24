
import streamlit as st
import pandas as pd
import plotly.express as px

from pathlib import Path
from src.detection import analyze_logs, investigation_summary
from src.csv_parser import (
    REQUIRED_COLUMNS,
    suggest_mapping,
    prepare_logs
)

from src.database import (
    initialize_database,
    save_investigation,
    get_investigation,
    get_all_investigations
)

initialize_database()

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="SentinelAI | SOC Operations",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.stApp {
    background-color: #0b1220;
    color: #e5e7eb;
}
[data-testid="stMetric"] {
    background: #151f32;
    border: 1px solid #263650;
    padding: 16px;
    border-radius: 10px;
}
h1, h2, h3 {
    color: #e5e7eb;
}
</style>
""", unsafe_allow_html=True)


# ---------------- HEADER ----------------

st.title("🛡️ SentinelAI")
st.caption(
    "AI-Assisted Threat Detection & SOC Investigation Lab"
)

st.divider()


# ---------------- SIDEBAR ----------------


# ---------------- SIDEBAR ----------------

st.sidebar.title("SOC Controls")

default_file = (
    Path(__file__).parent / "data" / "security_logs.csv"
)

uploaded_file = st.sidebar.file_uploader(
    "Upload Security Logs CSV",
    type=["csv"]
)

contamination = st.sidebar.slider(
    "ML Contamination",
    min_value=0.01,
    max_value=0.20,
    value=0.05,
    step=0.01
)

expected_countries = st.sidebar.text_input(
    "Expected Countries (comma separated)",
    value="IN"
)

country_baseline = {
    item.strip().upper()
    for item in expected_countries.split(",")
    if item.strip()
}

st.sidebar.caption(
    "Country baseline is a configurable demo assumption."
)

# ---------------- CSV PARSER ----------------

raw = None

if uploaded_file is not None:
    try:
        raw = pd.read_csv(uploaded_file)

        st.subheader("📂 CSV Column Mapping")
        st.caption(
            "Map your uploaded CSV columns to SentinelAI fields."
        )

        suggestions = suggest_mapping(raw.columns)

        mapping = {}

        for field in REQUIRED_COLUMNS:
            options = ["-- Select column --"] + list(raw.columns)

            suggested = suggestions.get(field)

            default_index = (
                options.index(suggested)
                if suggested in options
                else 0
            )

            selected = st.selectbox(
                f"Map {field}",
                options,
                index=default_index,
                key=f"mapping_{field}"
            )

            mapping[field] = (
                selected
                if selected != "-- Select column --"
                else None
            )

        if st.button("Validate and Process CSV"):
            try:
                accepted, rejected = prepare_logs(
                    raw,
                    mapping
                )

                st.session_state["parsed_logs"] = accepted
                st.session_state["rejected_logs"] = rejected

                st.success(
                    f"Validation complete: {len(accepted)} accepted, "
                    f"{len(rejected)} rejected."
                )

            except Exception as error:
                st.error(f"CSV validation failed: {error}")

    except Exception as error:
        st.error(f"Unable to read uploaded CSV: {error}")

    if "parsed_logs" not in st.session_state:
        st.info("Map the columns and click Validate and Process CSV.")
        st.stop()

    raw = st.session_state["parsed_logs"]

else:
    st.session_state.pop("parsed_logs", None)
    st.session_state.pop("rejected_logs", None)

    try:
        raw = pd.read_csv(default_file)
    except Exception as error:
        st.error(f"Unable to load default dataset: {error}")
        st.stop()

# ---------------- VALIDATE COUNTRY BASELINE ----------------

if not country_baseline:
    st.error("Enter at least one expected country.")
    st.stop()

# ---------------- DETECTION ENGINE ----------------

try:
    results = analyze_logs(
        raw,
        contamination=contamination,
        expected_countries=country_baseline
    )
    st.write("Current ML Contamination:", contamination)
    
except Exception as error:
    st.error(f"Unable to process security logs: {error}")
    st.stop()


# ---------------- KPI METRICS ----------------

total_events = len(results)

review_events = int(
    results["needs_review"].sum()
)

high_risk = int(
    (results["severity"] == "High").sum()
)

ml_anomalies = int(
    results["ml_anomaly"].sum()
)

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Events", total_events)
c2.metric("Needs Review", review_events)
c3.metric("High Risk Events", high_risk)
c4.metric("ML Anomalies", ml_anomalies)


st.divider()


# ---------------- CHARTS ----------------

left, right = st.columns(2)

with left:
    st.subheader("Severity Distribution")

    severity_data = (
        results["severity"]
        .value_counts()
        .reindex(["High", "Medium", "Low"], fill_value=0)
        .rename_axis("Severity")
        .reset_index(name="Events")
    )

    fig = px.bar(
        severity_data,
        x="Severity",
        y="Events",
        color="Severity",
        title="Security Events by Severity"
    )

    st.plotly_chart(fig, use_container_width=True)


with right:
    st.subheader("Risk Score Distribution")

    fig = px.histogram(
        results,
        x="risk_score",
        nbins=20,
        title="Event Risk Scores"
    )

    st.plotly_chart(fig, use_container_width=True)


st.divider()


# ---------------- INVESTIGATION QUEUE ----------------

st.subheader("🔍 SOC Investigation Queue")

search = st.text_input(
    "Search Event ID, Username or Source IP"
)

severity_filter = st.multiselect(
    "Filter by Severity",
    options=["High", "Medium", "Low"],
    default=["High", "Medium", "Low"]
)

ml_only = st.checkbox(
    "Show only ML anomalies"
)

queue = results[
    results["needs_review"]
].copy()

queue = queue[
    queue["severity"].isin(severity_filter)
]

if ml_only:
    queue = queue[queue["ml_anomaly"]]

if search:
    mask = (
        queue["event_id"].astype(str).str.contains(
            search, case=False, na=False
        )
        | queue["username"].astype(str).str.contains(
            search, case=False, na=False
        )
        | queue["src_ip"].astype(str).str.contains(
            search, case=False, na=False
        )
    )
    queue = queue[mask]

queue = queue.sort_values(
    "risk_score",
    ascending=False
)

display_columns = [
    "event_id",
    "timestamp",
    "username",
    "src_ip",
    "country",
    "rule_score",
    "risk_score",
    "severity",
    "ml_anomaly"
]

st.dataframe(
    queue[display_columns],
    use_container_width=True,
    hide_index=True
)

st.caption(
    f"Showing {len(queue)} events requiring analyst review."
)

# ---------------- CSV VALIDATION REPORT ----------------

if uploaded_file is not None and "rejected_logs" in st.session_state:

    rejected_df = st.session_state["rejected_logs"]

    st.subheader("📋 CSV Validation Report")

    st.metric(
        "Rejected Records",
        len(rejected_df)
    )

    if not rejected_df.empty:

        st.warning("Some records failed validation.")

        st.dataframe(
            rejected_df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download Rejected Records",
            data=rejected_df.to_csv(index=False).encode("utf-8"),
            file_name="sentinelai_rejected_records.csv",
            mime="text/csv"
        )

    else:
        st.success("All uploaded records passed validation.")


# ---------------- EVENT INVESTIGATION ----------------

st.divider()
st.subheader("🕵️ Event Investigation")

if not queue.empty:

    event_ids = queue["event_id"].astype(str).tolist()

    selected_id = st.selectbox(
        "Select Event ID",
        event_ids
    )

    selected_row = queue[
        queue["event_id"].astype(str) == selected_id
    ].iloc[0]

    a, b, c = st.columns(3)

    a.metric(
        "Risk Score",
        int(selected_row["risk_score"])
    )

    b.metric(
        "Rule Score",
        int(selected_row["rule_score"])
    )

    c.metric(
        "ML Anomaly",
        "Yes" if selected_row["ml_anomaly"] else "No"
    )

    st.markdown("### Event Information")

    details = {
        "Event ID": selected_row["event_id"],
        "Username": selected_row["username"],
        "Source IP": selected_row["src_ip"],
        "Country": selected_row["country"],
        "Timestamp": selected_row["timestamp"],
        "Severity": selected_row["severity"],
        "Detection Evidence": selected_row["detection_reasons"]
    }

    st.json(details)

    st.markdown("### Investigation Assistant")

    st.info(
        investigation_summary(selected_row)
    )

   

    st.markdown("### Analyst Investigation Record")

    record = get_investigation(selected_id)

    verdict_options = [
        "Pending",
        "Benign Activity",
        "Suspicious Activity",
        "Confirmed Incident"
    ]

    verdict = st.selectbox(
        "Analyst Verdict",
        verdict_options,
        index=verdict_options.index(record["verdict"])
    )

    notes = st.text_area(
        "Investigation Notes",
        value=record["notes"],
        placeholder="Record investigation findings..."
    )

    if st.button("Save Investigation Record"):
        save_investigation(
            selected_id,
            verdict,
            notes
        )
        st.success(
            f"Investigation saved for event {selected_id}."
        )
        st.rerun()

    if record["updated_at"]:
        st.caption(f"Last saved: {record['updated_at']}")
else:
    st.info("No events currently require investigation.")




# ---------------- EXPORT ----------------

st.divider()
st.subheader("📁 Security Reports")

csv_data = results.to_csv(
    index=False
).encode("utf-8")

st.download_button(
    label="Download Enriched Security Report",
    data=csv_data,
    file_name="sentinelai_security_report.csv",
    mime="text/csv"
)


saved_records = get_all_investigations()

if saved_records:
    investigation_df = pd.DataFrame(
        saved_records,
        columns=[
            "event_id",
            "verdict",
            "analyst_notes",
            "updated_at"
        ]
    )

    st.download_button(
        "Download Saved Investigation History",
        data=investigation_df.to_csv(index=False).encode("utf-8"),
        file_name="sentinelai_investigation_history.csv",
        mime="text/csv"
    )


# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "SentinelAI | Local SOC Analytics Prototype | "
    "Synthetic security data | Analyst validation required"
)
