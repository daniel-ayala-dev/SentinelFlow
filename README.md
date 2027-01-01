# SentinelFlow

**Security monitoring and incident investigation for a private Windows lab**

[Daniel Ayala](https://github.com/daniel-ayala-dev) · [Interactive lab demo](https://daniel-ayala-dev.github.io/SentinelFlow/) · [Watch the 30-second walkthrough](https://daniel-ayala-dev.github.io/SentinelFlow/SentinelFlow.mp4) · [Automated checks](https://github.com/daniel-ayala-dev/SentinelFlow/actions/workflows/checks.yml)

SentinelFlow helps an analyst decide which signals belong to the same incident, which system to inspect first and what evidence is still missing. It combines Windows event collection, infrastructure monitoring and incident triage in a React dashboard and a Tauri desktop application.

**Try it in a browser.** Open the [three-case demo](https://daniel-ayala-dev.github.io/SentinelFlow/) and switch between failed sign-ins, a database outage and routine activity. Each case pairs a recorded lab result with an investigation step and a limit of the evidence. The [standalone HTML file](docs/index.html) also works offline. It has no connection to a monitored computer.

## What the detector found

| Controlled input | Result | Analyst decision |
| --- | --- | --- |
| 47 failed sign-ins from one address against one Linux host within five minutes | 1 high-severity incident | Check for later successful sign-ins, scheduled jobs and outdated service credentials before escalating. |
| A database connection refusal and 10 dependent service timeouts | 1 critical incident with 10 affected services | Start with the database, then verify the order of failures against logs. |
| 12 routine metric samples | 0 incidents | Keep the samples as a negative control. |

These are repeatable lab outcomes. The negative control is too small to estimate a production false-positive rate.

## How the investigation works

**Authentication.** A sliding window tracks failed sign-ins separately by environment, host and source address. Five failures within five minutes meet the rule threshold. The [window tests](tests/test_detection.py) cover expiration exactly at the time boundary.

**Service dependencies.** For each failed component, breadth-first search identifies downstream dependents. The engine prioritizes the candidate that explains the most observed failures. A service reachable by two paths is counted once. The analyst still needs to verify causation.

**Windows evidence.** The optional collector processes selected event metadata and monitors access to decoy files containing dummy data. When available, a Windows audit record can establish a specific access event. A time-based match between two alerts is weaker evidence. [Investigation tests](tests/test_investigation.py) cover the distinction.

## Investigation example · A software build triggered a security alert

During a Windows lab build, the collector observed an installer running from a temporary directory with an outbound connection. A second signal showed Cargo starting the Rust compiler more than a hundred times in one minute. The correlation engine grouped the signals because they fell within two minutes of each other.

The package manager had verified the installer hash, and the process tree matched a build that was intentionally started at that time. This made a legitimate build the likely explanation. Timing alone could not establish that conclusion. The detection rules stayed enabled, since a blanket exclusion for temporary executables would also hide unrelated activity.

## System design

```mermaid
flowchart LR
    A[Optional Windows agent] --> B[FastAPI]
    B --> C[Redis Streams]
    C --> D[Detection and correlation]
    L[Synthetic lab] --> D
    D --> E[(Incident store)]
    E --> F[React dashboard]
    F --> G[Tauri desktop]
    E --> H[Optional delivery worker]
    H --> I[Windows and Telegram]
```

The Docker deployment uses PostgreSQL and Redis Streams. The quick start below uses SQLite and runs the detection engine in process. Synthetic scenarios and connected agents have separate data scopes. Background notifications apply only to agent incidents.

## Run the synthetic lab

From a clean checkout with Python 3.12 and Node.js 22, run the following in PowerShell. This path needs no host agent, audit policy changes, Telegram token or external model.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open [the local lab](http://127.0.0.1:8000/?scope=lab). Choose **Run simulation → Failed authentication** and inspect the evidence. Next, run **Database outage → Inspect dependencies**. Run **Normal activity** to compare the results in **Simulations**.

To verify the cases without a running server, use the project virtual environment.

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_api.py -k test_scenarios -q
.\.venv\Scripts\python.exe -m pytest -q
```

## Scope and trade-offs

- **Deployment.** This is a single-user, loopback-only lab. Keep the live dashboard, ingestion API, Grafana and Prometheus private. Only the static walkthrough belongs on a public website.
- **Coverage.** Full Windows coverage requires a temporary elevated reader and appropriate auditing. Without these, some short-lived processes and decoy accesses may be missed.
- **Detection.** Threshold rules and an Isolation Forest highlight activity for review. A legitimate software build can also create a burst of process launches.
- **Response.** Analysts decide what to do. Optional local model summaries use selected incident attributes. The system does not remediate hosts automatically.

## Code guide

| Area | Entry points |
| --- | --- |
| Rules, baselines and correlation | [Detection](backend/detection.py) · [Service](backend/service.py) |
| Windows collection and evidence | [Event reader](windows_events.ps1) · [Behavior sensor](behavior_sensor.py) · [Investigation](windows_investigation.py) |
| Delivery and desktop controls | [Delivery queue](backend/notifications.py) · [Windows worker](windows_notifications.py) · [Tauri shell](desktop/src-tauri/src/main.rs) |
| Tests and continuous integration | [Test suite](tests/) · [GitHub Actions](.github/workflows/checks.yml) |

[Windows setup and monitoring guide in Hebrew](README.he.md)
