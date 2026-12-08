# SOC Incident Investigation Report – SSH Brute-Force Lab

> Complete this report after running the searches. Do not present synthetic lab activity as a real-world incident.

## 1. Case details
- Case ID:
- Analyst:
- Investigation date:
- Data source: `data/ssh_logs.json` (synthetic training data)
- SIEM: Splunk

## 2. Alert summary
- Alert name: Repeated SSH authentication failures
- Detection threshold: 5 or more failed attempts from one source IP
- First observed:
- Last observed:
- Source IP(s):
- Targeted username(s):

## 3. Evidence
| Evidence item | Observed result |
|---|---|
| Total SSH events | |
| Failed logins | |
| Successful logins | |
| Top source IP | |
| Failed attempts from top IP | |
| Targeted usernames | |

## 4. Analysis
- Did one source generate repeated failures?
- Were multiple usernames targeted?
- Was there a successful login from the same source after failures?
- Is the activity expected/authorised?
- What additional evidence would you collect?

## 5. Assessment
- Classification: True positive / False positive / Needs more information
- Severity: Low / Medium / High
- Confidence: Low / Medium / High
- Rationale:

## 6. Recommended response
- Validate the source IP with asset/network owners.
- Review authentication events around the same time.
- Check whether any account was successfully accessed.
- If confirmed and authorised by policy, follow the organisation's account-protection and containment process.
- Preserve relevant logs and escalate according to the incident-response procedure.

## 7. MITRE ATT&CK mapping
Potential mapping for repeated password guessing: **T1110 – Brute Force**. Use only when the observed behaviour supports the mapping; a threshold alone is not conclusive.

## 8. Conclusion
Write a short evidence-based conclusion using your actual search results.
