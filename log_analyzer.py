from collections import Counter
from datetime import datetime

log_file = "sample_log.txt"
report_file = "security_report.txt"

failed_attempts = []
ip_addresses = []

with open(log_file, "r") as file:
    for line in file:
        if "Failed password" in line:
            failed_attempts.append(line)
            ip = line.split("from ")[1].strip()
            ip_addresses.append(ip)

total_failed = len(failed_attempts)
ip_count = Counter(ip_addresses)

print("===== SECURITY LOG ANALYSIS =====")
print("Total Failed Attempts:", total_failed)
print("\nSuspicious IP Activity:")

for ip, count in ip_count.items():
    print(ip, "->", count, "failed attempts")
    if count > 2:
        print("⚠ ALERT: Possible Brute Force Attack from", ip)

# Save report to file
with open(report_file, "w") as report:
    report.write("Security Log Report\n")
    report.write("Generated on: " + str(datetime.now()) + "\n\n")
    report.write("Total Failed Attempts: " + str(total_failed) + "\n\n")

    for ip, count in ip_count.items():
        report.write(ip + " -> " + str(count) + " failed attempts\n")

print("\nReport saved as security_report.txt")