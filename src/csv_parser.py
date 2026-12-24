
import pandas as pd
import re

REQUIRED_COLUMNS = [
    "event_id",
    "timestamp",
    "username",
    "src_ip",
    "country",
    "hour",
    "failed_attempts",
    "login_success",
    "new_device",
    "bytes_sent"
]

ALIASES = {
    "event_id": ["event_id", "eventid", "id", "log_id"],
    "timestamp": ["timestamp", "time", "datetime", "event_time"],
    "username": ["username", "user", "account", "user_name"],
    "src_ip": ["src_ip", "source_ip", "ip_address", "client_ip"],
    "country": ["country", "country_code", "geo_country"],
    "hour": ["hour", "event_hour"],
    "failed_attempts": [
        "failed_attempts", "failed_logins", "login_failures"
    ],
    "login_success": [
        "login_success", "success", "login_status"
    ],
    "new_device": ["new_device", "unknown_device"],
    "bytes_sent": [
        "bytes_sent", "outbound_bytes", "data_sent"
    ]
}


def normalize_header(name):
    return re.sub(
        r"[^a-z0-9]",
        "",
        str(name).strip().lower()
    )


def suggest_mapping(columns):
    normalized = {
        normalize_header(column): column
        for column in columns
    }

    mapping = {}

    for target, aliases in ALIASES.items():
        mapping[target] = None

        for alias in aliases:
            key = normalize_header(alias)

            if key in normalized:
                mapping[target] = normalized[key]
                break

    return mapping


def prepare_logs(raw, mapping):

    if raw.empty:
        raise ValueError("Uploaded CSV contains no records.")

    # Check required mappings (hour is optional)
    missing = [
        field for field in REQUIRED_COLUMNS
        if field != "hour"
        and (
            not mapping.get(field)
            or mapping[field] not in raw.columns
        )
    ]

    if missing:
        raise ValueError(
            "Please map these required fields: "
            + ", ".join(missing)
        )

    # Create standardized DataFrame
    out = pd.DataFrame()

    for target in REQUIRED_COLUMNS:

        source = mapping.get(target)

        if source and source in raw.columns:
            out[target] = raw[source].copy()

        elif target == "hour":
            out[target] = pd.NA

    # Derive hour from timestamp
    timestamps = pd.to_datetime(
        out["timestamp"],
        errors="coerce"
    )

    hours = pd.to_numeric(
        out["hour"],
        errors="coerce"
    )

    out["hour"] = hours.where(
        hours.between(0, 23),
        timestamps.dt.hour
    )

    # Validate text fields
    text_fields = [
        "event_id",
        "timestamp",
        "username",
        "src_ip",
        "country"
    ]

    for field in text_fields:
        out[field] = (
            out[field]
            .astype("string")
            .str.strip()
        )

    # Validate numeric fields
    numeric_fields = [
        "hour",
        "failed_attempts",
        "login_success",
        "new_device",
        "bytes_sent"
    ]

    for field in numeric_fields:
        out[field] = pd.to_numeric(
            out[field],
            errors="coerce"
        )

    # Check valid records
    valid = (
        out[text_fields].notna().all(axis=1)
        & out[text_fields].ne("").all(axis=1)
        & out["hour"].between(0, 23)
        & out["failed_attempts"].ge(0)
        & out["login_success"].isin([0, 1])
        & out["new_device"].isin([0, 1])
        & out["bytes_sent"].ge(0)
    )

    rejected = out.loc[~valid].copy()
    accepted = out.loc[valid].copy()

    if accepted.empty:
        raise ValueError(
            "No valid records found. Check your column mapping and data."
        )

    if accepted["event_id"].duplicated().any():
        raise ValueError(
            "Duplicate Event IDs found. Please make them unique."
        )

    accepted["country"] = (
        accepted["country"].str.upper()
    )

    return (
        accepted.reset_index(drop=True),
        rejected.reset_index(drop=True)
    )
