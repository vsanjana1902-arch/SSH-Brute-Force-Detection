# SSH Log Analysis – Brute Force Attack Detection

**Project type:** SOC Analyst L1 / SIEM log-analysis lab  
**SIEM:** Splunk Enterprise or Splunk Cloud  
**Dataset:** Synthetic SSH authentication events supplied in `data/ssh_logs.json`

## 1. Objective

Analyse SSH authentication events, identify repeated failed logins, identify source IP addresses generating suspicious activity, and document an investigation. This is a defensive training lab. The included IP addresses are documentation-only example ranges and do not identify real attackers.

## 2. Project contents

```text
SSH_Log_Analysis_Project/
├── README.md
├── data/
│   └── ssh_logs.json
├── scripts/
│   └── analyze_ssh_logs.py
├── splunk/
│   ├── ssh_detection_queries.spl
│   └── ssh_dashboard.xml
└── reports/
    └── incident_report_template.md
```

## 3. Requirements

- Splunk Enterprise (local) or Splunk Cloud. A suitable trial/free entitlement may be used.
- Python 3.9+ only if you want to run the optional Python analysis script.
- No third-party Python packages are required.

## 4. Run the optional Python analysis

Open a terminal in this project folder and run:

```bash
python scripts/analyze_ssh_logs.py
```

The script reads the JSON-lines dataset and prints event totals, failed/successful login counts, and source IPs with at least 5 failed attempts.

## 5. Import the logs into Splunk

1. Open Splunk and sign in.
2. Go to **Settings → Add Data → Upload**.
3. Select `data/ssh_logs.json`.
4. Set the source type to `_json` (JSON).
5. Set the host to `SSHServer` if the upload screen allows it.
6. Create or select an index such as `security`.
7. Submit the upload.
8. Open **Search & Reporting** and select an appropriate time range (for example, All time).

The SPL queries in this project use `source="ssh_logs.json"`. If Splunk displays a different source value, replace that filter with the actual value shown in your events. If you choose a different index, add `index=your_index_name` to each query.

## 6. Core Splunk searches

### Total events

```spl
source="ssh_logs.json" sourcetype="_json"
| stats count AS total_events
```

### Failed and successful logins

```spl
source="ssh_logs.json" sourcetype="_json"
| stats count(eval(status="failed")) AS failed_logins
        count(eval(status="success")) AS successful_logins
```

### Top source IPs by failed login count

```spl
source="ssh_logs.json" sourcetype="_json" status="failed"
| stats count AS failed_attempts by id.orig_h
| sort - failed_attempts
```

### Brute-force candidates (5 or more failures)

```spl
source="ssh_logs.json" sourcetype="_json" status="failed"
| stats count AS failed_attempts values(username) AS targeted_users by id.orig_h
| where failed_attempts >= 5
| sort - failed_attempts
```

### Failed attempts over time

```spl
source="ssh_logs.json" sourcetype="_json" status="failed"
| timechart span=15m count AS failed_logins
```

### Invalid or targeted usernames

```spl
source="ssh_logs.json" sourcetype="_json" status="failed"
| stats count AS attempts by username id.orig_h
| sort - attempts
```

## 7. Dashboard

To create the dashboard manually:
1. In Splunk, open **Dashboards → Create New Dashboard**.
2. Name it `SSH Log Analysis`.
3. Choose a Classic Dashboard / Simple XML option if available.
4. Open the dashboard source editor.
5. Copy the XML from `splunk/ssh_dashboard.xml` and save.

If your Splunk version uses a different dashboard editor, create the panels manually with the SPL searches above.

## 8. Investigation workflow

1. Establish the event volume and time range.
2. Separate failed and successful authentication events.
3. Group failures by source IP.
4. Review usernames targeted by each source.
5. Compare suspicious activity with successful logins from the same source.
6. Check whether the activity is expected or authorised before escalating.
7. Record evidence, impact, confidence, and recommended next steps.

**Important:** A threshold match is an alert candidate, not proof of a compromise. Confirm context before classifying an incident.

## 9. Expected lab observations

The supplied synthetic dataset intentionally contains:
- Repeated failed login attempts from three documentation-only source IPs.
- A mixture of successful and failed logins from other example IPs.
- Multiple usernames to practise account-targeting analysis.

Run the searches and record the actual counts displayed by your Splunk instance in your report. Do not copy expected numbers from another person's environment.

## 10. Resume wording (use only after you complete and understand the lab)

**SSH Log Analysis and Brute-Force Detection | Splunk**
- Ingested and analysed synthetic SSH authentication logs in Splunk.
- Created SPL searches to identify repeated failed logins and rank source IPs by failed-attempt volume.
- Investigated targeted usernames and documented alert triage and escalation considerations.

## 11. Evidence checklist

- [ ] Screenshot of successful data ingestion
- [ ] Screenshot of failed vs successful login statistics
- [ ] Screenshot of top source IPs
- [ ] Screenshot of brute-force candidate search
- [ ] Screenshot of dashboard
- [ ] Completed incident report with your own findings

## 12. Limitations

This is a learning project using synthetic sample data. It does not connect to a live SSH server, block IP addresses, or prove that a real attack occurred. Geo-location enrichment is not included because the sample addresses are documentation-only ranges.
