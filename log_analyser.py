import csv
from collections import Counter

FILE = "../examples/sample_security_events.csv"

with open(FILE, newline="", encoding="utf-8") as file:
    events = list(csv.DictReader(file))

counts = Counter(event["event_type"] for event in events)

print("Security Event Summary")
print("----------------------")

for event_type, count in counts.items():
    print(f"{event_type}: {count}")

failed = counts.get("LOGIN_FAILED", 0)

if failed >= 3:
    print("\nALERT: Multiple failed login events detected.")
else:
    print("\nNo threshold alert detected.")
