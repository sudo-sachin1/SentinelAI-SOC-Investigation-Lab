
import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURES = [
    "hour",
    "failed_attempts",
    "login_success",
    "new_device",
    "bytes_sent"
]


def analyze_logs(
    df: pd.DataFrame,
    contamination: float = 0.05,
    expected_countries=None
) -> pd.DataFrame:

    required = {
        "event_id",
        "timestamp",
        "username",
        "src_ip",
        "country",
        *FEATURES
    }

    missing = required.difference(df.columns)

    if missing:
        raise ValueError(
            f"Dataset is missing columns: {', '.join(sorted(missing))}"
        )

    if df.empty:
        raise ValueError("Dataset contains no security events.")

    if expected_countries is None:
        expected_countries = {"IN"}

    expected_countries = {
        str(country).strip().upper()
        for country in expected_countries
    }

    out = df.copy()

    # Convert numeric columns safely
    for col in FEATURES:
        out[col] = pd.to_numeric(
            out[col], errors="coerce"
        ).fillna(0)

    # Normalize binary fields
    out["login_success"] = (
        out["login_success"].clip(0, 1)
    )

    out["new_device"] = (
        out["new_device"].clip(0, 1)
    )

    # Machine Learning anomaly detection
    model = IsolationForest(
        n_estimators=150,
        contamination=min(
            max(float(contamination), 0.01), 0.20
        ),
        random_state=42
    )

    predictions = model.fit_predict(out[FEATURES])

    out["ml_anomaly"] = predictions == -1
    out["anomaly_score"] = -model.score_samples(
        out[FEATURES]
    )

    # Rule-based detection
    reasons = []
    rule_scores = []

    for _, row in out.iterrows():

        event_reasons = []
        score = 0

        failed = row["failed_attempts"]
        login_success = row["login_success"]
        hour = row["hour"]
        new_device = row["new_device"]
        bytes_sent = row["bytes_sent"]

        country = str(row["country"]).strip().upper()

        # Multiple failed login attempts
        if failed >= 5:
            event_reasons.append(
                "Multiple failed login attempts"
            )
            score += 30

        # Successful login after repeated failures
        if failed >= 5 and login_success == 1:
            event_reasons.append(
                "Successful login after repeated failures"
            )
            score += 20

        # Unusual login hours
        if hour <= 5:
            event_reasons.append(
                "Login during unusual hours"
            )
            score += 15

        # New device detection
        if new_device == 1:
            event_reasons.append(
                "New device observed"
            )
            score += 15

        # Country baseline comparison
        if country not in expected_countries:
            event_reasons.append(
                "Login from outside configured country baseline"
            )
            score += 15

        # Unusually high outbound data
        if bytes_sent >= 3_000_000:
            event_reasons.append(
                "Unusually high outbound data volume"
            )
            score += 25

        reasons.append(
            "; ".join(event_reasons)
            if event_reasons
            else "No detection signal from configured checks"
        )

        rule_scores.append(min(score, 100))

    out["detection_reasons"] = reasons
    out["rule_score"] = rule_scores

    # Combined risk score
    out["risk_score"] = (
        out["rule_score"]
        + (out["ml_anomaly"].astype(int) * 15)
    ).clip(upper=100)

    # Severity classification
    out["severity"] = pd.cut(
        out["risk_score"],
        bins=[-1, 19, 49, 100],
        labels=["Low", "Medium", "High"]
    ).astype(str)

    # Analyst review priority
    out["needs_review"] = (
        (out["risk_score"] >= 30)
        | out["ml_anomaly"]
    )

    return out


def investigation_summary(row):

    return f"""
    SENTINELAI - SECURITY EVENT INVESTIGATION

    Event ID: {row['event_id']}
    Username: {row['username']}
    Source IP: {row['src_ip']}
    Country: {row['country']}
    Timestamp: {row['timestamp']}

    Risk Score: {row['risk_score']}
    Rule Score: {row['rule_score']}
    Severity: {row['severity']}

    Detection Evidence:
    {row['detection_reasons']}

    ML Anomaly: {row['ml_anomaly']}

    Analyst Recommendations:
    1. Verify whether the login activity is legitimate.
    2. Check the user's recent authentication history.
    3. Validate the source IP and device information.
    4. Review outbound data transfer if flagged.
    5. Record investigation findings before closing the alert.

    Important:
    An ML anomaly is an investigation lead,
    not proof of malicious activity.
    """
