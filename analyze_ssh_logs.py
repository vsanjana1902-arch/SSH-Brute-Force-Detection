#!/usr/bin/env python3
"""Basic defensive analysis of JSON-lines SSH authentication logs."""
import json
from collections import Counter
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parents[1] / "data" / "ssh_logs.json"
BRUTE_FORCE_THRESHOLD = 5

def main():
    events = []
    with DATA_FILE.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                print(f"Skipping invalid JSON on line {line_number}: {exc}")

    failed = [e for e in events if e.get("status") == "failed"]
    successful = [e for e in events if e.get("status") == "success"]
    counts = Counter(e.get("id.orig_h", "unknown") for e in failed)

    print("SSH LOG ANALYSIS SUMMARY")
    print("=" * 32)
    print(f"Total events: {len(events)}")
    print(f"Failed logins: {len(failed)}")
    print(f"Successful logins: {len(successful)}")
    print("\nSource IPs with repeated failed logins:")
    candidates = [(ip, count) for ip, count in counts.most_common()
                  if count >= BRUTE_FORCE_THRESHOLD]
    if not candidates:
        print("No source IP met the configured threshold.")
    else:
        for ip, count in candidates:
            users = sorted({e.get("username", "unknown") for e in failed
                            if e.get("id.orig_h") == ip})
            print(f"- {ip}: {count} failures; targeted users: {', '.join(users)}")

    print("\nTriage reminder: threshold matches are candidates, not proof.")
    print("Validate source ownership, timing, expected admin activity, and any")
    print("successful login after failures before escalating.")

if __name__ == "__main__":
    main()
