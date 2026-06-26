import boto3
import csv

from checks.iam_check import check_iam_users
from checks.s3_check import check_s3_bucket
from checks.security_group import check_security_groups


iam = boto3.client('iam')
s3 = boto3.client('s3')
ec2 = boto3.client('ec2')


print("Running AWS Security Audit...\n")

report = []

# Collect findings
report += check_iam_users(iam)
report += check_s3_bucket(s3)
report += check_security_groups(ec2)


print("\n===== SECURITY REPORT =====\n")

if len(report) == 0:
    print("No security issues detected (or checks not triggering).")

else:
    for item in report:
        print(
            item["Severity"],
            "|",
            item["Resource"],
            "|",
            item["Issue"]
        )



# WRITE CSV ONCE (IMPORTANT FIX)
import os

os.makedirs("reports", exist_ok=True)

with open("reports/audit_report.csv", "w", newline="") as file:

    writer = csv.DictWriter(
        file,
        fieldnames=["Resource", "Issue", "Severity"]
    )

    writer.writeheader()
    writer.writerows(report)

print("\nReport saved to reports/audit_report.csv")