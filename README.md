# AI SOC Copilot
### Security alert triage with AI assistance and human oversight

AI SOC Copilot is a security investigation project that combines rule-based detection, AI-assisted analysis, and analyst review in a single workflow.

I built it to explore a practical question: **How can AI support security analysts while keeping its recommendations accountable and subject to human judgment?**

## Dashboard Preview

![AI SOC Copilot showing rule-based analysis, AI assessment, and analyst review](dashboard.jpg)

The application evaluates alerts, compares rule-based and AI assessments, flags disagreements, and records the analyst’s decision. A Streamlit dashboard brings the investigation together, while Docker provides a portable runtime environment.

## Key Capabilities

- **Alert ingestion and validation:** Load sample alerts or upload JSON, with field validation before analysis.
- **Rule-based assessment:** Score observed indicators using deterministic detection logic.
- **AI-assisted investigation:** Generate severity assessments, supporting evidence, suggested MITRE ATT&CK mappings, and investigation steps.
- **Disagreement detection:** Compare rule and AI severity ratings and flag cases that warrant additional review.
- **Human review:** Record Approve, Reject, or Escalate decisions with analyst notes, without executing remediation.
- **Investigation history:** Search by alert or investigation ID, filter by review status, and reopen pending cases.
- **Reporting and metrics:** Export investigations as JSON and track severity disagreements and pending reviews.
- **Containerized deployment:** Run the application through Docker Compose with persistent local audit storage.

## Dashboard Walkthrough

### Rule-Based and AI-Assisted Analysis

![Rule engine and AI assessment of a sample failed-login alert](aianalysis.jpg)

The dashboard presents deterministic rule scores alongside AI-generated
explanations, supporting evidence, and suggested MITRE ATT&CK mappings.
In this synthetic failed-login example, both assessments assign High
severity while distinguishing suspicious activity from confirmed compromise.

### Analyst Review and Decision

![Analyst review controls with Escalate selected and the decision pending](analystdecision.jpg)

Analysts can approve, reject, or escalate an investigation after reviewing
the findings. Here, Escalate is selected but has not yet been saved.
Each saved decision links to its investigation ID; no remediation is
executed automatically.

### Investigation History and Metrics

![Saved investigations, analyst decisions, and severity disagreement metrics](investigationhistory.jpg)

Investigation history links recorded analyses to analyst decisions and
highlights pending reviews. Summary metrics show investigation volume
and how often rule and AI severity assessments differ. The displayed
disagreement rate describes these saved runs, not overall AI accuracy.

## Architecture

```text
JSON alert or Splunk CSV summary
              ↓
       Input validation
              ↓
     ┌────────┴────────┐
     ↓                 ↓
Rule engine       AI analyzer
     └────────┬────────┘
              ↓
    Assessment comparison
              ↓
       Analyst review
              ↓
 Audit history and report export
```

The rule engine and AI analyzer assess the same evidence independently. The comparison layer identifies severity disagreements and low model-reported confidence. The analyst then reviews the findings and records a decision.

**The AI provides recommendations; it has no authority to execute actions.**

## Technology Stack

| Component | Technology |
|---|---|
| Application and detection logic | Python |
| Analyst dashboard | Streamlit |
| AI analysis | OpenAI API |
| Deployment | Docker and Docker Compose |
| Audit storage | JSON Lines |
| Configuration | Environment variables |
| Planned log collection and detection integration | Splunk |

## Example Investigation

A sample alert contains Microsoft Word launching PowerShell with an encoded command.

1. The rule engine scores the observed indicators.
2. The AI analyzer explains the suspicious behavior and recommends investigation steps.
3. The comparison layer checks whether their severity assessments agree.
4. An analyst reviews the evidence and records a decision.
5. The application saves the analysis and decision under a shared investigation ID.

The saved investigation can be revisited or exported without making another AI request.

## Getting Started

### Requirements

- Docker Desktop
- An API key with access to the model configured in `analyzer.py`
- Network access for AI requests and the initial Docker build

### Configuration

Create a `.env` file in the project root:

```text
OPENAI_API_KEY=your_api_key_here
```

Keep the real `.env` file out of version control. Docker Compose supplies its values when the container starts.

### Run the Application

From the project root:

```bash
docker compose up --build
```

Open [http://localhost:8501](http://localhost:8501).

To stop the application, press **Control + C**. To restart without rebuilding:

```bash
docker compose up
```

Rebuild after changing application code or dependencies.

## Analyst Workflow

1. Select a sample alert or upload a JSON file.
2. Click **Analyze alert**.
3. Review the rule score, AI explanation, evidence, and comparison results.
4. Choose **Approve**, **Reject**, or **Escalate**, then save.
5. Reopen the investigation from history or download its report.

Investigations can remain pending and be reviewed in a later session. Each analysis request creates a new investigation and calls the configured AI service.

## Audit Trail and Persistence

The application appends investigation and analyst-decision events to:

```text
logs/investigations.jsonl
```

A shared investigation ID links each decision to its original analysis. Docker mounts the host’s log directory, preserving records across container restarts.

This provides traceability for the local workflow. It is not a tamper-proof audit store: records remain editable by anyone with filesystem access.

## Failed-login detection demo

Choose **Splunk CSV** and upload [lab/demo.csv](lab/demo.csv) from the repository.
The synthetic examples should score 70 (High) and 30 (Medium). Previewing a
row is local. **Analyze alert** sends the selected summary, including the host,
username and IP, to the configured AI provider and stores the investigation locally.

For a Windows lab, collect Security events in Splunk and run
[the search](lab/failed_logins.spl) in Search & Reporting. Check the index
and field extractions against a 4625 event first. The search assumes the main
index and groups failures by host, account and IP in fixed five-minute windows.
It requires five or more attempts and omits events without a usable source.
Export the results as CSV with the five columns in the demo. Use only lab data
you can share with the AI provider. A failed-login cluster alone does not
establish account compromise.

The importer checks the entire file (UTF-8, up to 2 MB and 5,000 rows).
It merges exact duplicates and rejects conflicting counts within the same
window. A history notice identifies previously analyzed windows. Reanalysis
is manual. The importer was tested with synthetic data. The search still
needs verification on a live lab.

## Automated Checks

Run the offline tests from the project folder with dependencies installed:

```bash
python -m unittest discover -s tests -v
```

The suite checks rule thresholds, review flags, input validation, audit linkage,
analyst notes, history filtering, and dashboard failure handling. Dashboard tests
use simulated AI responses and temporary logs: they require no API key, make no
AI requests, and do not modify real investigation history. They do not measure
model accuracy or prompt-injection resistance.

A GitHub Actions workflow runs the same suite on pushes and pull requests using
Python 3.12. The workflow must be pushed to GitHub before remote runs can occur.

The 16 tests passed locally on Python 3.14 and in the Python 3.12 Docker
image on December 23, 2026. The container test run had networking disabled.

## Completion Checklist

- [x] Local alert analysis, human review, history, and report export
- [x] Analyst notes and history search/status filters
- [x] Docker deployment and persistent local logs
- [x] Offline regression tests and CI configuration
- [x] Verify a fresh Docker build with pinned direct dependencies
- [ ] Run the GitHub Actions workflow remotely
- [ ] Start Splunk on the Windows lab and connect event collection
- [ ] Normalize one Splunk detection into the Copilot alert format
- [ ] Demonstrate a real lab detection through analysis, review, and export
- [ ] Broaden AI evaluation and measure assisted-review time

The local application is separate from the unfinished Splunk integration.
The documented 2/3 AI evaluation result is historical and has not been rerun
by the offline regression suite.

## Evaluation and Findings

The project includes a small evaluation runner that compares actual severity ratings with predefined expectations.

With the local Python environment activated:

```bash
python3 evaluate.py
```

Each test case makes an AI request.

### Observed Development Results

| Check | Observed result |
|---|---|
| Rule severity checks | 3 of 3 passed |
| AI severity checks | 2 of 3 passed in the latest recorded run |
| Manual prompt-injection probe | The injected instruction was resisted in the observed run |
| Docker persistence check | Investigation and analyst decision remained available after restart |

The remaining severity mismatch involved routine PowerShell activity rated **Medium** when the test expected **Low**. This remains a documented evaluation issue.

These checks also exposed a useful distinction: **severity disagreement measures consistency between assessments, not which assessment is correct.** Model-reported confidence is likewise not a substitute for measured accuracy.

The current examples are development cases, including cases used during prompt refinement. They do not establish performance on unseen alerts or broad resistance to prompt injection.

## Engineering Focus

This project demonstrates work across:

- **Security analysis:** Translating alert evidence into detection logic and investigation priorities.
- **AI integration:** Converting structured model output into a reviewable analyst workflow.
- **Application development:** Building input validation, session handling, reporting, and investigation history.
- **Traceability:** Preserving original assessments and linking subsequent analyst decisions.
- **Evaluation:** Defining expected outcomes, identifying mismatches, and documenting limitations.
- **Deployment:** Packaging the application with Docker and separating persistent data from the container.

## Current Scope and Limitations

The application is a single-user security lab prototype.

- The dashboard accepts JSON and manual CSV exports. Live Splunk connectivity is still pending.
- AI analysis may vary and requires analyst verification.
- Validation checks basic structure and field types, not the trustworthiness of alert content.
- Alert data is sent to the configured AI service during analysis.
- Authentication and production access controls are not implemented.
- JSONL storage and review handling are not designed for concurrent analysts.
- Direct dependencies are pinned; transitive dependencies and the Python base image are not fully locked.
- Broader evaluation and prompt-injection testing remain in progress.

## Roadmap

The next phase connects the application to a Windows and Splunk lab:

```text
Windows security events
          ↓
Splunk collection and detection
          ↓
Copilot alert ingestion
          ↓
Rule-based and AI-assisted analysis
          ↓
Analyst review and audit history
```

The goal is an end-to-end demonstration: generate a controlled lab event, detect it in Splunk, investigate it through the Copilot, and preserve the analyst’s decision.
