# SentinelAI – AI-Assisted Threat Detection & SOC Investigation Lab

**A Defensive SOC Analytics & Investigation Portfolio Project**

SentinelAI is a local, Python-based SOC analytics prototype designed to demonstrate security log ingestion, data validation, rule-based detection, machine-learning anomaly detection, risk scoring, and analyst investigation workflows.

It combines **Pandas, Scikit-learn Isolation Forest, Streamlit, Plotly, and SQLite** to provide an interactive security monitoring and investigation dashboard.

## 1. Key Features

### Security Log Ingestion
- Upload external security log CSV files.
- Support different CSV column naming conventions through automatic column mapping.
- Validate incoming records before analysis.
- Separate accepted and rejected records.
- Generate a rejected-record report for analyst review.

### Detection Engine
- Rule-based detection for suspicious authentication and activity patterns.
- Isolation Forest for unsupervised anomaly detection.
- Configurable ML contamination threshold.
- Combined risk scoring from detection signals.
- Low, Medium, and High severity classification.

### Detection Scenarios
- Multiple failed login attempts.
- Successful login after repeated failures.
- Unusual login hours.
- Login from a new device.
- Country deviation from the configured baseline.
- High outbound data volume.
- ML-detected anomalous activity.

### SOC Investigation Dashboard
- Security event KPIs.
- Severity distribution and risk score charts.
- Searchable investigation queue.
- Severity and ML anomaly filters.
- Event-level investigation details.
- Template-based Investigation Assistant.
- Analyst verdict and investigation notes.

### Database & Reporting
- SQLite-based investigation record persistence.
- Saved investigation history.
- Export analyzed events to CSV.
- Export rejected records for review.

## 2. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application |
| Pandas | Data processing |
| Scikit-learn | Isolation Forest |
| Streamlit | Interactive dashboard |
| Plotly | Data visualization |
| SQLite | Investigation record storage |
| Unittest | Automated testing |

## 3. Project Structure

```text
SentinelAI_MVP/
│
├── .venv/
├── dashboard.py
├── README.md
├── requirements.txt
├── RUN_SENTINELAI.bat
│
├── src/
│   ├── __init__.py
│   ├── detection.py
│   ├── csv_parser.py
│   └── database.py
│
├── data/
│   ├── security_logs.csv
│   ├── alternate_security_logs.csv
│   └── sentinelai.db
│
└── tests/
    └── test_detection.py
```

## 4. Requirements

- Windows 10/11
- Python 3.10 or newer
- Internet connection for initial dependency installation

## 5. Installation & Execution

Open Command Prompt inside the project directory.

### Step 1: Activate the virtual environment

```cmd
.venv\Scripts\activate.bat
```

### Step 2: Install project dependencies

```cmd
python -m pip install -r requirements.txt
```

### Step 3: Run SentinelAI

```cmd
python -m streamlit run dashboard.py
```

The dashboard normally opens at:

`http://localhost:8501`

**Note:** The `.venv` folder contains the project's isolated Python environment. Keep it inside the project directory. For sharing the project, another user can recreate it using the installation commands.

## 6. CSV Dataset Schema

The detection engine uses the following standardized fields:

| Field | Description |
|---|---|
| event_id | Unique event identifier |
| timestamp | Event timestamp |
| username | Account associated with the event |
| src_ip | Source IP address |
| country | Source country |
| hour | Event hour |
| failed_attempts | Failed login count |
| login_success | Login success indicator |
| new_device | New device indicator |
| bytes_sent | Outbound data volume |

The CSV Parser maps supported alternative column names to the standardized schema and validates records before processing.

## 7. Automated Testing

Run the automated tests using:

```cmd
python -m unittest discover -s tests -v
```

**Verified result:**
- 5 automated tests executed.
- All 5 tests passed.
- Test execution completed successfully (`OK`).

## 8. Detection Workflow

1. Upload a security log CSV.
2. Map and validate incoming columns.
3. Separate accepted and rejected records.
4. Process valid records through the detection engine.
5. Apply rule-based checks and Isolation Forest.
6. Calculate risk scores and severity labels.
7. Review flagged events in the investigation queue.
8. Add analyst verdicts and investigation notes.
9. Export analyzed results for reporting.

## 9. Important Scope & Limitations

- Included datasets are synthetic and intended for educational and portfolio demonstrations.
- An ML anomaly is an investigation lead, not proof of malicious activity.
- The Investigation Assistant is deterministic and template-based; it does not use an external generative AI service.
- Risk scores and detection thresholds are illustrative, not production-validated.
- Isolation Forest is trained on the dataset loaded at runtime.
- This is a local CSV-based analytics prototype, not a real-time SIEM or automated incident response platform.
- Production deployment would require representative historical data, measured detection performance, access controls, and integration with actual security log sources.

## 10. Interview Explanation

"SentinelAI is a Python-based SOC analytics and investigation prototype. I developed a pipeline that accepts security logs in CSV format, validates incoming records, and applies both rule-based detection and unsupervised anomaly detection using Isolation Forest. The application combines detection signals into a risk score, categorizes events by severity, and provides an investigation queue for analyst review. I also implemented SQLite persistence for analyst notes and verdicts, along with CSV reporting and automated unit tests."

## 11. Suggested Project Demonstration

1. Launch the Streamlit dashboard.
2. Upload a sample or alternate CSV file.
3. Demonstrate automatic column mapping and validation.
4. Review security KPIs and detection charts.
5. Adjust the ML contamination slider.
6. Investigate a high-risk event.
7. Explain the `detection_reasons` behind the alert.
8. Save an analyst verdict and notes.
9. Demonstrate saved investigation history.
10. Export the analyzed events and rejected records.

---

**Project:** SentinelAI – AI-Assisted Threat Detection & SOC Investigation Lab  
**Category:** Defensive Cybersecurity / SOC Analytics  
**Purpose:** Learning, practical demonstration, and cybersecurity portfolio development.

## Project Demo Video


https://github.com/user-attachments/assets/a6bd4a9f-ac85-4031-b0fe-ffc7f98cb6ac



Watch the working demonstration of SentinelAI:

[▶ Watch SentinelAI Demo](assets/sentinelai-demo.mp4)
